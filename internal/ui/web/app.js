"use strict";

// pqaudit web UI. Every piece of scan data goes into the page with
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
  const res = await fetch(url, { headers: { "X-PQAudit": "1" }, signal });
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
    else if (err instanceof TypeError) setStatus(mode, "Can't reach pqaudit. Is `pqaudit ui` still running in your terminal?", "error");
    else setStatus(mode, err.message, "error");
  } finally {
    if (state.controller[mode] === controller) {
      state.controller[mode] = null;
      setBusy(mode, false);
    }
  }
}

function scanNow() {
  const path = els.path.value.trim();
  run("files", "/api/scan", { path, gitignore: els.gitignore.checked ? "1" : "0" },
    `Scanning ${path || "the current folder"}…`,
    (data) => {
      localStorage.setItem("pqaudit.path", path);
      const s = data.summary;
      const found = s.total
        ? `Found ${plural(s.total, "finding")} in ${plural(data.groups.length, "group")}.`
        : "No keys or certificates found.";
      // Say so when files weren't read, so an empty result isn't taken for a clean one.
      const parts = [found];
      const n = data.skipped.length;
      if (n) parts.push(`${plural(n, "file")} over ${data.max_size} ${n === 1 ? "wasn't" : "weren't"} read.`);
      const ign = data.gitignored.length;
      if (ign) parts.push(`${pathCount(data.gitignored)} listed in .gitignore ${ign === 1 ? "wasn't" : "weren't"} read.`);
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
      localStorage.setItem("pqaudit.targets", els.targets.value.trim());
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
  localStorage.setItem("pqaudit.mode", mode);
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
    meta = [h("span", { class: "path" }, d.path), ` · ${plural(s.files_scanned, "file")} scanned in ${fmtMs(d.duration_ms)}`];
    if (s.third_party) meta.push(` · ${plural(s.third_party, "finding is", "findings are")} someone else's (server keys, CA bundles, public root CAs)`);
    if (d.skipped.length) meta.push(` · ${plural(d.skipped.length, "file")} over ${d.max_size} not read`);
    if (d.gitignored?.length) meta.push(` · ${pathCount(d.gitignored)} in .gitignore not read`);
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
  const skipped = d.skipped || [];
  const ignored = d.gitignored || [];
  const parts = [];
  if (state.mode === "servers") {
    if (d.errors.length) parts.push(`${plural(d.errors.length, "server")} couldn't be reached`);
  } else {
    if (d.errors.length) parts.push(`${plural(d.errors.length, "file")} couldn't be read`);
    if (skipped.length) parts.push(`${plural(skipped.length, "file")} over ${d.max_size} not read`);
    if (ignored.length) parts.push(`${pathCount(ignored)} in .gitignore not read`);
  }
  els.warnings.hidden = !parts.length;
  els.warnings.querySelector("summary").textContent = parts.join(" · ");
  els.warnings.querySelector("ul").replaceChildren(
    ...d.errors.map((e) => h("li", {}, e)),
    ...skipped.map((f) => h("li", {}, `${f}: over ${d.max_size}, not read (pqaudit --max-size reads it)`)),
    ...ignored.map((f) => h("li", {}, `${f}: listed in .gitignore, not read (untick "Skip files listed in .gitignore" to read it)`)));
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
    tool: "pqaudit",
    version: state.version,
    ...(servers ? { targets: d.targets } : { path: d.path }),
    summary: d.summary,
    findings: d.groups.flatMap((g) => g.findings),
    ...(d.skipped?.length ? { skipped: d.skipped } : {}),
    ...(d.gitignored?.length ? { gitignored: d.gitignored } : {}),
    errors: d.errors,
  };
  const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2) + "\n"], { type: "application/json" }));
  const name = `pqaudit-${servers ? "probe-" : ""}${new Date().toISOString().slice(0, 10)}.json`;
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
    els.path.value = localStorage.getItem("pqaudit.path") || info.default_path;
    els.targets.value = localStorage.getItem("pqaudit.targets") || "";
  } catch (err) {
    setStatus(state.mode, err instanceof TypeError ? "Can't reach pqaudit. Is `pqaudit ui` still running?" : err.message, "error");
    return;
  }
  setMode(localStorage.getItem("pqaudit.mode") === "servers" ? "servers" : "files");
  // Scanning files is local and quick, so it runs on load. Probing connects
  // to other machines, so it waits for you to press Probe.
  setStatus("servers", "Press Probe to check the servers listed above.");
  scanNow();
})();
