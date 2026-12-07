"use strict";

// pqinventory web UI. Every piece of scan data goes into the page with
// textContent (never innerHTML), so file names can't inject markup.
//
// Two tabs share one results view: "files" scans a folder, "servers" probes
// live TLS/SSH servers. Each keeps its own results, status and request.

const RISKS = ["critical", "high", "medium", "low", "ok"]; // most to least urgent
const NAMES = { critical: "Critical", high: "High", medium: "Medium", low: "Low", ok: "OK" };
const rank = (risk) => RISKS.length - RISKS.indexOf(risk);

const $ = (sel) => document.querySelector(sel);
const els = {
  path: $("#path"), dirs: $("#dirs"), gitignore: $("#gitignore"), targets: $("#targets"),
  status: $("#status"),
  results: $("#results"), meta: $("#scan-meta"), tiles: $("#tiles"), bar: $("#bar"),
  filter: $("#filter"), hideThird: $("#hide-third"), hideThirdLabel: $("#hide-third-label"),
  clearFilters: $("#clear-filters"),
  toggleAll: $("#toggle-all"), exportBtn: $("#export"), groups: $("#groups"),
  warnings: $("#warnings"), tip: $("#tip"), version: $("#version"),
  scopeHint: $("#scope-hint"), folderOnly: document.querySelectorAll(".folder-only"),
};

// What the Files tab can scan. "folder" is one folder or file; the others
// are general scans of this computer.
const SCOPES = {
  common: {
    label: "Usual key locations",
    hint: "Where keys usually live: ~/.ssh, /etc/ssh, trust stores, Docker and Kubernetes folders, Java keystores. Takes seconds.",
    busy: "Scanning the usual key locations…",
  },
  home: {
    label: "Home folder",
    hint: "The usual key locations, plus every file in your home folder except ~/Library and package caches. Can take a few minutes.",
    busy: "Scanning your home folder… This can take a few minutes.",
  },
  disk: {
    label: "Whole disk",
    hint: "Everything your account can read. Can take a long time; Cancel stops it.",
    busy: "Scanning the whole disk… This can take a long time.",
  },
  folder: { label: "One folder", hint: "", busy: "" },
};
const forms = {
  files: $("#scan-form"),
  servers: $("#probe-form"),
};

const state = {
  mode: "files",
  data: { files: null, servers: null },
  status: { files: ["", ""], servers: ["", ""] }, // [text, kind]
  controller: { files: null, servers: null },
  version: "",
  selected: new Set(), // risks picked in the tiles; empty = all
  query: "",
  hideThird: false,
  open: new Set(),     // keys of expanded groups, kept across re-renders
};
const current = () => state.data[state.mode];

// ---------- helpers ----------

function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value == null || value === false) continue;
    if (key === "class") el.className = value;
    else if (key === "dataset") Object.assign(el.dataset, value);
    else if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else el.setAttribute(key, value === true ? "" : value);
  }
  el.append(...children.flat().filter((c) => c != null && c !== false));
  return el;
}

// Text where `backticks` mark code.
const richText = (text) => text.split("`").map((part, i) => (i % 2 ? h("code", {}, part) : part));

const plural = (n, one, many = one + "s") => `${n.toLocaleString()} ${n === 1 ? one : many}`;
// listCount names how many paths a capped list stands for: "2 files and
// 1 folder" when the whole list is here, else the total.
const listCount = (list, total) =>
  list.length === total ? pathCount(list) : plural(total, "file or folder", "files and folders");
// "2 files and 1 folder", for paths whose folders end in "/".
const pathCount = (paths) => {
  const dirs = paths.filter((p) => p.endsWith("/")).length;
  const files = paths.length - dirs;
  if (!dirs) return plural(files, "file");
  if (!files) return plural(dirs, "folder");
  return `${plural(files, "file")} and ${plural(dirs, "folder")}`;
};
const fmtPct = (p) => (p > 0 && p < 1 ? "<1%" : `${Math.round(p)}%`);
const fmtMs = (ms) => (ms < 1000 ? `${Math.round(ms)} ms` : `${(ms / 1000).toFixed(1)} s`);
const groupKey = (g) => [g.risk, g.label, g.what, g.reason].join("|");
const splitTargets = (text) => text.split(/[\s,]+/).filter(Boolean);

async function api(path, params = {}, signal) {
  const url = new URL(path, location.origin);
  for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
  const res = await fetch(url, { headers: { "X-PQInventory": "1" }, signal });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || `Request failed (${res.status})`);
  return body;
}

// setStatus records a tab's status and shows it if that tab is open.
function setStatus(mode, text, kind = "") {
  state.status[mode] = [text, kind];
  if (mode === state.mode) showStatus();
}
function showStatus() {
  const [text, kind] = state.status[state.mode];
  els.status.className = `status ${kind}`;
  els.status.textContent = text;
}

// ---------- scanning and probing ----------

function setBusy(mode, busy) {
  const form = forms[mode];
  const submit = form.querySelector("button[type=submit]");
  submit.disabled = busy;
  submit.textContent = busy ? submit.dataset.busy : submit.dataset.idle;
  form.querySelector(".cancel").hidden = !busy;
  if (mode === state.mode) els.results.setAttribute("aria-busy", String(busy));
}

// run sends one request for a tab, replacing any it already has in flight.
async function run(mode, path, params, busyText, done) {
  state.controller[mode]?.abort();
  const controller = new AbortController();
  state.controller[mode] = controller;
  setBusy(mode, true);
  setStatus(mode, busyText, "busy");
  try {
    const data = await api(path, params, controller.signal);
    state.data[mode] = data;
    if (mode === state.mode) {
      state.open.clear();
      render();
    }
    setStatus(mode, done(data));
  } catch (err) {
    const what = mode === "files" ? "Scan" : "Probe";
    if (err.name === "AbortError") setStatus(mode, `${what} cancelled.`);
    else if (err instanceof TypeError) setStatus(mode, "Can't reach pqinventory. Is `pqinventory ui` still running in your terminal?", "error");
    else setStatus(mode, err.message, "error");
  } finally {
    if (state.controller[mode] === controller) {
      state.controller[mode] = null;
      setBusy(mode, false);
    }
  }
}

const selectedScope = () => document.querySelector("input[name=scope]:checked").value;

// setScope shows the folder box only for "One folder" and says what the
// other scopes cover. Choosing doesn't scan: Scan does.
function setScope(scope) {
  for (const radio of document.querySelectorAll("input[name=scope]")) radio.checked = radio.value === scope;
  const folder = scope === "folder";
  for (const el of els.folderOnly) el.hidden = !folder;
  els.scopeHint.hidden = folder;
  els.scopeHint.textContent = SCOPES[scope].hint;
}

// idlePrompt is the status before the first scan of a scope that doesn't run on load.
const idlePrompt = (scope) =>
  scope === "folder" ? "Type a folder or file to scan." : `Press Scan to scan the ${SCOPES[scope].label.toLowerCase()}.`;

function scanNow() {
  const scope = selectedScope();
  const path = els.path.value.trim();
  if (scope === "folder" && !path) {
    setStatus("files", "Type a folder or file to scan.", "error");
    els.path.focus();
    return;
  }
  const params = scope === "folder" ? { path, gitignore: els.gitignore.checked ? "1" : "0" } : { scope };
  run("files", "/api/scan", params, scope === "folder" ? `Scanning ${path}…` : SCOPES[scope].busy,
    (data) => {
      localStorage.setItem("pqinventory.scope", scope);
      if (scope === "folder") localStorage.setItem("pqinventory.path", path);
      const s = data.summary;
      const found = s.total
        ? `Found ${plural(s.total, "finding")} in ${plural(data.groups.length, "group")}.`
        : "No keys or certificates found.";
      // Say so when files weren't read, so an empty result isn't taken for a clean one.
      const parts = [found];
      const n = s.files_skipped || 0;
      if (n) parts.push(`${plural(n, "file")} over ${data.max_size} ${n === 1 ? "wasn't" : "weren't"} read.`);
      if (s.gitignored) parts.push(`${listCount(data.gitignored, s.gitignored)} listed in .gitignore ${s.gitignored === 1 ? "wasn't" : "weren't"} read.`);
      if (s.denied) parts.push(`${listCount(data.denied, s.denied)} couldn't be read: no permission.`);
      return parts.join(" ");
    });
}

function probeNow() {
  const list = splitTargets(els.targets.value);
  if (!list.length) {
    setStatus("servers", "List at least one server to probe.", "error");
    els.targets.focus();
    return;
  }
  run("servers", "/api/probe", { targets: list.join(" ") },
    `Probing ${plural(list.length, "server")}…`,
    (data) => {
      localStorage.setItem("pqinventory.targets", els.targets.value.trim());
      const s = data.summary;
      const parts = [];
      if (s.servers_probed) parts.push(`Probed ${plural(s.servers_probed, "server")}: ${plural(s.total, "finding")} in ${plural(data.groups.length, "group")}.`);
      if (data.errors.length) parts.push(`${plural(data.errors.length, "server")} couldn't be reached.`);
      return parts.join(" ");
    });
}

// ---------- tabs ----------

function setMode(mode) {
  state.mode = mode;
  localStorage.setItem("pqinventory.mode", mode);
  for (const [m, form] of Object.entries(forms)) form.hidden = m !== mode;
  for (const radio of document.querySelectorAll("input[name=mode]")) radio.checked = radio.value === mode;

  const servers = mode === "servers";
  els.filter.placeholder = servers ? "Filter by server, algorithm or fingerprint" : "Filter by file, algorithm or fingerprint";
  els.hideThirdLabel.hidden = servers; // probed servers aren't marked third-party
  state.selected.clear();
  state.query = "";
  state.hideThird = false;
  state.open.clear();
  els.filter.value = "";
  els.hideThird.checked = false;
  els.results.setAttribute("aria-busy", String(state.controller[mode] != null));

  showStatus();
  render();
}

// ---------- rendering ----------

function render() {
  const d = current();
  els.results.hidden = !d;
  if (!d) return;
  const s = d.summary;

  let meta;
  if (state.mode === "servers") {
    meta = [`${plural(s.servers_probed || 0, "server")} probed in ${fmtMs(d.duration_ms)}`];
    if (d.errors.length) meta.push(` · ${plural(d.errors.length, "server")} couldn't be reached`);
  } else {
    const where = d.scope ? SCOPES[d.scope]?.label ?? d.scope : d.path;
    meta = [h("span", { class: "path" }, where)];
    if (d.scope === "common" && s.locations?.length) meta.push(` (${s.locations.join(", ")})`);
    meta.push(` · ${plural(s.files_scanned, "file")} scanned in ${fmtMs(d.duration_ms)}`);
    if (s.third_party) meta.push(` · ${plural(s.third_party, "finding is", "findings are")} someone else's (server keys, CA bundles, public root CAs)`);
    if (s.files_skipped) meta.push(` · ${plural(s.files_skipped, "file")} over ${d.max_size} not read`);
    if (s.gitignored) meta.push(` · ${listCount(d.gitignored, s.gitignored)} in .gitignore not read`);
    if (s.denied) meta.push(` · ${listCount(d.denied, s.denied)} not readable (no permission)`);
  }
  els.meta.replaceChildren(...meta);

  renderTiles(s);
  renderBar(s);
  renderGroups();
  renderWarnings(d);
}

function renderTiles(s) {
  els.tiles.replaceChildren(...RISKS.map((risk) => {
    const n = s.counts[risk] || 0;
    return h("button", {
      type: "button",
      class: `tile risk-${risk}${n ? "" : " zero"}`,
      "aria-pressed": String(state.selected.has(risk)),
      onclick: () => {
        state.selected.has(risk) ? state.selected.delete(risk) : state.selected.add(risk);
        renderTiles(s);
        renderGroups();
      },
    },
    h("span", { class: "tile-label" }, h("span", { class: "dot", "aria-hidden": "true" }), NAMES[risk]),
    h("span", { class: "tile-value" }, n.toLocaleString()));
  }));
}

function renderBar(s) {
  els.bar.hidden = !s.total;
  const segs = RISKS.filter((r) => s.counts[r]).map((risk) => {
    const n = s.counts[risk];
    const label = `${NAMES[risk]}: ${plural(n, "finding")} (${fmtPct((n / s.total) * 100)})`;
    const seg = h("span", { class: `seg risk-${risk}`, tabindex: "0", role: "img", "aria-label": label });
    seg.style.flexGrow = n; // CSSOM, which the page's CSP allows
    const show = () => showTip(seg, label);
    seg.addEventListener("pointerenter", show);
    seg.addEventListener("focus", show);
    seg.addEventListener("pointerleave", hideTip);
    seg.addEventListener("blur", hideTip);
    return seg;
  });
  els.bar.setAttribute("aria-label", "Risk distribution: " + segs.map((x) => x.getAttribute("aria-label")).join(", "));
  els.bar.replaceChildren(...segs);
}

function showTip(el, text) {
  els.tip.textContent = text;
  els.tip.hidden = false;
  const r = el.getBoundingClientRect();
  const t = els.tip.getBoundingClientRect();
  const x = Math.max(8, Math.min(r.left + r.width / 2 - t.width / 2, innerWidth - t.width - 8));
  els.tip.style.left = `${x}px`;
  els.tip.style.top = `${r.top - t.height - 6}px`;
}
function hideTip() { els.tip.hidden = true; }

function haystack(g) {
  const parts = [g.label, g.what, g.reason, g.fix, g.mix];
  for (const f of g.findings) parts.push(f.file, f.fingerprint, f.detail, f.algorithm, f.kind, ...(f.notes || []));
  return parts.filter(Boolean).join(" ").toLowerCase();
}

function visibleGroups() {
  const q = state.query.trim().toLowerCase();
  return current().groups.filter((g) =>
    (!state.selected.size || state.selected.has(g.risk)) &&
    !(state.hideThird && g.third_party) &&
    (!q || haystack(g).includes(q)));
}

function renderGroups() {
  const d = current();
  const all = d.groups;
  const groups = visibleGroups();
  const filtering = state.selected.size || state.query.trim() || state.hideThird;
  els.clearFilters.hidden = !filtering;
  // Size the algorithm column to the longest name across all groups, so it
  // doesn't jump while filtering; past 24 characters the name wraps.
  const longest = Math.max(12, ...all.map((g) => g.label.length));
  els.groups.style.setProperty("--alg-chars", Math.min(24, longest));

  const nodes = [];
  if (!all.length) {
    nodes.push(h("p", { class: "empty" }, state.mode === "servers"
      ? "None of the servers could be reached."
      : `No keys or certificates found in ${plural(d.summary.files_scanned, "file")}.`));
  } else if (!groups.length) {
    nodes.push(h("p", { class: "empty" }, "No groups match the filters. ",
      h("button", { type: "button", class: "link", onclick: clearFilters }, "Clear filters")));
  }
  groups.forEach((g, i) => {
    if (i > 0 && rank(g.risk) < rank("medium") && rank(groups[i - 1].risk) >= rank("medium")) {
      nodes.push(h("h3", { class: "divider" }, "For information (low / ok)"));
    }
    nodes.push(groupCard(g));
  });
  els.groups.replaceChildren(...nodes);
  syncToggleAll();
}

function groupCard(g) {
  const key = groupKey(g);
  return h("details", { class: `group risk-${g.risk}`, open: state.open.has(key), dataset: { key } },
    h("summary", {},
      h("span", { class: "badge" }, h("span", { class: "dot", "aria-hidden": "true" }), NAMES[g.risk]),
      h("span", { class: "alg" }, g.label),
      h("span", { class: "what" }, g.what, g.third_party ? h("span", { class: "tag" }, "third-party") : null),
      h("span", { class: "loc" }, g.locations)),
    h("div", { class: "group-body" },
      g.mix ? h("p", { class: "mix" }, g.mix) : null,
      h("p", {}, richText(g.reason)),
      g.fix ? h("p", { class: "fix" }, h("strong", {}, "Fix"), richText(g.fix)) : null,
      findingsTable(g.findings)));
}

function findingsTable(findings) {
  return h("table", { class: "findings" },
    h("thead", {}, h("tr", {},
      h("th", { scope: "col" }, state.mode === "servers" ? "Server" : "Location"),
      h("th", { scope: "col" }, "Fingerprint"),
      h("th", { scope: "col" }, "Details"))),
    h("tbody", {}, findings.map((f) => h("tr", {},
      h("td", { class: "mono" }, f.line > 1 ? `${f.file}:${f.line}` : f.file),
      h("td", { class: "mono fp" }, f.fingerprint || "—"),
      h("td", {},
        h("div", { class: "kind" }, f.kind.replaceAll("-", " ").replace(/\b(tls|ssh)\b/g, (s) => s.toUpperCase())),
        f.detail ? h("div", {}, f.detail) : null,
        (f.notes || []).map((n) => h("div", { class: "note" }, n)))))));
}

function renderWarnings(d) {
  const s = d.summary;
  const skipped = d.skipped || [];
  const ignored = d.gitignored || [];
  const denied = d.denied || [];
  const parts = [];
  if (state.mode === "servers") {
    if (d.errors.length) parts.push(`${plural(d.errors.length, "server")} couldn't be reached`);
  } else {
    if (d.errors.length) parts.push(`${plural(d.errors.length, "file")} couldn't be read`);
    if (s.files_skipped) parts.push(`${plural(s.files_skipped, "file")} over ${d.max_size} not read`);
    if (s.gitignored) parts.push(`${listCount(ignored, s.gitignored)} in .gitignore not read`);
    if (s.denied) parts.push(`${listCount(denied, s.denied)} not readable (no permission)`);
  }
  // The server sends at most a few hundred of each list; say how many more there are.
  const more = (list, total) => (total > list.length ? [h("li", { class: "note" }, `…and ${plural(total - list.length, "more")}`)] : []);
  els.warnings.hidden = !parts.length;
  els.warnings.querySelector("summary").textContent = parts.join(" · ");
  els.warnings.querySelector("ul").replaceChildren(
    ...d.errors.map((e) => h("li", {}, e)),
    ...skipped.map((f) => h("li", {}, `${f}: over ${d.max_size}, not read (pqinventory --max-size reads it)`)),
    ...more(skipped, s.files_skipped || 0),
    ...ignored.map((f) => h("li", {}, `${f}: listed in .gitignore, not read (untick "Skip files listed in .gitignore" to read it)`)),
    ...more(ignored, s.gitignored || 0),
    ...denied.map((f) => h("li", {}, `${f}: no permission to read`)),
    ...more(denied, s.denied || 0));
}

function clearFilters() {
  state.selected.clear();
  state.query = "";
  state.hideThird = false;
  els.filter.value = "";
  els.hideThird.checked = false;
  renderTiles(current().summary);
  renderGroups();
}

// Expand/collapse all: expanded only once every visible group is open.
function syncToggleAll() {
  const items = [...els.groups.querySelectorAll("details.group")];
  const allOpen = items.length > 0 && items.every((d) => d.open);
  els.toggleAll.setAttribute("aria-expanded", String(allOpen));
  els.toggleAll.textContent = allOpen ? "Collapse all" : "Expand all";
  els.toggleAll.disabled = items.length === 0;
}

// ---------- events ----------

for (const radio of document.querySelectorAll("input[name=mode]")) {
  radio.addEventListener("change", () => setMode(radio.value));
}

forms.files.addEventListener("submit", (e) => {
  e.preventDefault();
  scanNow();
});
forms.servers.addEventListener("submit", (e) => {
  e.preventDefault();
  probeNow();
});
for (const [mode, form] of Object.entries(forms)) {
  form.querySelector(".cancel").addEventListener("click", () => state.controller[mode]?.abort());
}

// Enter adds a line in the server list; Ctrl+Enter or Cmd+Enter probes.
els.targets.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
    e.preventDefault();
    forms.servers.requestSubmit();
  }
});

for (const radio of document.querySelectorAll("input[name=scope]")) {
  radio.addEventListener("change", () => {
    setScope(radio.value);
    // Until something has been scanned, the status says what Scan will do.
    if (!state.data.files && !state.controller.files) setStatus("files", idlePrompt(radio.value));
  });
}

for (const btn of document.querySelectorAll("[data-path]")) {
  btn.addEventListener("click", () => {
    els.path.value = btn.dataset.path;
    scanNow();
  });
}
for (const btn of document.querySelectorAll("[data-targets]")) {
  btn.addEventListener("click", () => {
    els.targets.value = btn.dataset.targets.split(" ").join("\n");
    probeNow();
  });
}

let dirTimer;
els.path.addEventListener("input", () => {
  clearTimeout(dirTimer);
  dirTimer = setTimeout(async () => {
    try {
      const { dirs } = await api("/api/dirs", { prefix: els.path.value });
      els.dirs.replaceChildren(...dirs.map((d) => h("option", { value: d })));
    } catch { /* suggestions are optional */ }
  }, 150);
});

els.filter.addEventListener("input", () => {
  state.query = els.filter.value;
  renderGroups();
});
els.hideThird.addEventListener("change", () => {
  state.hideThird = els.hideThird.checked;
  renderGroups();
});
els.clearFilters.addEventListener("click", clearFilters);

els.toggleAll.addEventListener("click", () => {
  const expand = els.toggleAll.getAttribute("aria-expanded") !== "true";
  for (const d of els.groups.querySelectorAll("details.group")) d.open = expand;
});

// toggle doesn't bubble, hence capture
document.addEventListener("toggle", (e) => {
  if (!(e.target instanceof HTMLDetailsElement) || !e.target.matches("details.group")) return;
  e.target.open ? state.open.add(e.target.dataset.key) : state.open.delete(e.target.dataset.key);
  syncToggleAll();
}, { capture: true });

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") hideTip();
});

els.exportBtn.addEventListener("click", () => {
  const d = current();
  if (!d) return;
  const servers = state.mode === "servers";
  const report = {
    tool: "pqinventory",
    version: state.version,
    ...(servers ? { targets: d.targets } : d.scope ? { scope: d.scope } : { path: d.path }),
    summary: d.summary,
    findings: d.groups.flatMap((g) => g.findings),
    ...(d.skipped?.length ? { skipped: d.skipped } : {}),
    ...(d.gitignored?.length ? { gitignored: d.gitignored } : {}),
    ...(d.denied?.length ? { denied: d.denied } : {}),
    errors: d.errors,
  };
  const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2) + "\n"], { type: "application/json" }));
  const name = `pqinventory-${servers ? "probe-" : ""}${new Date().toISOString().slice(0, 10)}.json`;
  const a = h("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 0);
});

// ---------- start ----------

(async function init() {
  try {
    const info = await api("/api/info");
    state.version = info.version;
    els.version.textContent = `v${info.version}`;
    // A path given to `pqinventory ui` wins over what the page remembers.
    els.path.value = info.default_path || localStorage.getItem("pqinventory.path") || "";
    els.targets.value = localStorage.getItem("pqinventory.targets") || "";
    const saved = localStorage.getItem("pqinventory.scope");
    setScope(info.default_path ? "folder" : SCOPES[saved] ? saved : "common");
  } catch (err) {
    setStatus(state.mode, err instanceof TypeError ? "Can't reach pqinventory. Is `pqinventory ui` still running?" : err.message, "error");
    return;
  }
  setMode(localStorage.getItem("pqinventory.mode") === "servers" ? "servers" : "files");
  // A quick local scan runs on load. A home or disk scan can take minutes,
  // and probing connects to other machines, so those wait for the button.
  setStatus("servers", "Press Probe to check the servers listed above.");
  const scope = selectedScope();
  if (scope === "home" || scope === "disk" || (scope === "folder" && !els.path.value)) setStatus("files", idlePrompt(scope));
  else scanNow();
})();
