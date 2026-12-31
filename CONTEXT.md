# Why pqinventory exists

Governments and the largest tech companies tell organisations to do three things first: find where quantum-vulnerable cryptography (RSA, elliptic curves, classical key exchange) is used, rank it by risk, and migrate it on a fixed schedule. pqinventory does the finding and ranking. This file lists the sources, as of 14 December 2026, plus the US statement and NIST dates of 30 December.

Items marked *(secondary)* come from news coverage because the primary page couldn't be read.

## Policy and deadlines

### EU joint statement: "Securing Tomorrow, Today: Transitioning to Post-Quantum Cryptography"
- 30 Nov 2024, from the national cybersecurity agencies of 18 EU member states, led by BSI (Germany), ANSSI (France) and the Netherlands. Updated 1 July 2025. The EU roadmap cites it as coming from 21 European states.
- Says post-quantum cryptography must become a top priority and start now, and the most sensitive data should be protected by 2030 at the latest.
- [BSI press release](https://www.bsi.bund.de/EN/Service-Navi/Presse/Pressemitteilungen/Presse2024/241127_Post-Quantum_Cryptography.html) · [ANSSI](https://cyber.gouv.fr/en/publications/jointly-led-international-publications/transitioning-to-post-quantum-cryptography/) · [PDF 2024](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/PQC-joint-statement.pdf) · [PDF 2025](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/PQC-joint-statement-2025.pdf)

### EU Coordinated Implementation Roadmap (June 2025, v1.1)
- Written by the NIS Cooperation Group, following the April 2024 Commission Recommendation.
- Threat: "store now, decrypt later". Data that must stay secret for 10 years or more is high-risk.
- By end of 2026: first steps done and national roadmaps in place. By end of 2030: high-risk systems migrated. By end of 2035: medium-risk systems migrated, low-risk ones as far as feasible.
- The first of the "First Steps" is a cryptographic inventory, which it calls a "no-regret" move for every entity. It notes that discovery tools can help, and recommends CBOM as the format.
- [Roadmap](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography) · [EU PQC policy](https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography)

### EU Quantum Act, proposed 25 Nov 2026 (COM(2026) 965)
- Not yet adopted.
- Public bodies covered by NIS2 would have to require post-quantum cryptography in some digital purchases, starting about six months after the law takes effect.
- Member states would have to follow the EU roadmap. The Commission could impose binding, faster deadlines if attacks improve.
- [Council document](https://data.consilium.europa.eu/doc/document/ST-16438-2026-INIT/en/pdf) · [GovInfoSecurity](https://www.govinfosecurity.com/europe-proposes-50-billion-euro-fund-for-quantum-tech-a-33525)

### NIST transition timelines (30 Dec 2026)
These dates replace the ones in NIST IR 8547 and SP 800-131A.

| Algorithm | Deprecated | Disallowed |
|---|---|---|
| Elliptic curves under 384 bits, including P-256 and Ed25519 | now | after 2027 |
| RSA (2048 bits or more), P-384 and larger curves, safe-prime Diffie-Hellman (2048 bits or more) | after 2028 | after 2032 (planned) |
| DSA signing, Diffie-Hellman with FIPS 186-type parameters | | now |

- Checking old signatures, and recomputing keys for data that is already protected, stays allowed after those dates as "legacy use".
- A classical key exchange can stay as one half of a hybrid with ML-KEM, even after it's disallowed on its own.
- The page doesn't list X25519, secp256k1 or pairing-based curves.
- NIST gives two reasons: progress toward a quantum computer that can break this cryptography, and the recent findings by US AI labs. It says it "remains confident" in its post-quantum standards.
- NIST will update the page as it assesses new research, so check it for the current dates.
- [News](https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition) · [Timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines) (also as JSON and CSV)

### NIST IR 8547, final (27 Oct 2026)
- Its dates (deprecated after 2030, disallowed after 2035) were replaced on 30 December. See above.
- Tells organisations to treat the migration as a current priority, "beginning with cryptographic inventories".
- [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)

### US Executive Order 14412 and OMB M-26-15 (June 2026)
- EO 14412: "Securing the Nation Against Advanced Cryptographic Attacks".
- The US government's most sensitive systems must use post-quantum key exchange by 31 Dec 2030 and post-quantum signatures by 31 Dec 2031. Agencies should cut as much quantum risk as feasible by the end of 2030.
- M-26-15 makes a cryptographic inventory, using automated tools, the first phase. *(secondary)*
- Deadlines are as quoted in NIST IR 8547. [M-26-15 summary](https://postquantum.com/security-pqc/omb-m-26-15-pqc-migration/)

### CISA, NSA and NIST guidance
- *Quantum-Readiness* factsheet (Aug 2023): make a cryptographic inventory, starting with cryptographic discovery. [CISA](https://cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography)
- *Strategy for Migrating to Automated PQC Discovery and Inventory Tools* (Sept 2024): automated discovery of network traffic, file systems, databases and software packages. Each record needs the algorithm, what it is used for and the key length, which certificates show directly. [PDF](https://cisa.gov/sites/default/files/2024-09/Strategy-for-Migrating-to-Automated-PQC-Discovery-and-Inventory-Tools.pdf)

### UK NCSC timeline (March 2025)
- 2028: discovery and an initial plan done. 2031: priority migrations done. 2035: everything migrated.
- [NCSC timelines](https://ncsc.gov.uk/guidance/pqc-migration-timelines)

### NSA CNSA 2.0 (national security systems) *(secondary)*
- Browsers, servers and cloud services should prefer post-quantum algorithms from 2025 and use them exclusively by 2033. Everything should be quantum-resistant by 2035.
- [Entrust summary](https://www.entrust.com/resources/learn/what-is-cnsa-2-0)

## News, 25 November to 30 December 2026

- **25 Nov: EU Quantum Act proposed.** See above.
- **30 Nov: Anthropic publishes four lattice papers.** They describe a new quantum attack on Module-LWE and Module-SIS, the maths under ML-KEM and ML-DSA. Cloudflare, the NCSC and Singapore's CSA all call it purely theoretical: it would need billions of logical qubits and doesn't affect deployed systems. The papers are on [GitHub](https://github.com/anthropics/formal-math/tree/main/lattices) (not read).
- **1 Dec: NCSC statement.** ML-KEM and ML-DSA are not threatened and its advice is unchanged. Organisations should get clear visibility of their data, assets and suppliers, and plan for crypto-agility. [NCSC](https://www.ncsc.gov.uk/news/ncsc-statement-on-recent-post-quantum-cryptography-research)
- **1 Dec: Cloudflare, "Post-quantum cryptography is still safe".** RSA and elliptic curves will fall to quantum computers well before lattices. [Blog](https://blog.cloudflare.com/pq-is-still-safe/)
- **2 Dec: US joint statement from ONCD, NSA and CISA.** US AI companies disclosed discoveries that affect "some cryptography currently in use" (no algorithm named). The agencies see no immediate, widespread threat but say infrastructure must be upgraded quickly. It points to EO 14412. [CISA](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)
- **2 Dec: NSA advisory.** Owners and vendors of national security systems should move to post-quantum cryptography immediately, with CNSA 2.0 required in new purchases. *(secondary)* It reportedly asks for an inventory of where public-key encryption, signatures and firmware checks are used. It also reportedly covers TLS 1.3, reissuing certificates and isolating systems that can't be upgraded. [NSA](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) (403) · [The Hacker News](https://thehackernews.com/2026/12/nsa-urges-immediate-post-quantum.html)
- **2 Dec: Industry joint statement.** Amazon, Anthropic, Apple, Cloudflare, Google, Meta, Microsoft, OpenAI and Oracle back the US call to move to NIST's post-quantum standards "as soon as possible". It sets no dates. [OpenAI](https://openai.com/index/joint-statement-post-quantum-cryptography/) · [Anthropic](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography)
- **2 Dec: NCSC "urgent action".** Organisations with high-value data or critical systems should finish their highest-priority actions by 1 Jan 2031 and adopt the NCSC's post-quantum TLS profiles. [NCSC](https://www.ncsc.gov.uk/news/ncsc-advises-urgent-action-on-migration-to-post-quantum-cryptography)
- **3 Dec: Cloudflare moves its fully post-quantum target from 2029 to 2027.** 73% of human connections to Cloudflare already use post-quantum key exchange; authentication is next. [Blog](https://blog.cloudflare.com/project-quantum-leap/)
- **3 Dec: Let's Encrypt changes its key-size advice.** ACME clients should default to ECDSA P-384 or RSA-3072 certificates. It is speeding up Merkle Tree Certificates, which use ML-DSA, and aims for early February 2027 with no firm date. [Let's Encrypt](https://letsencrypt.org/2026/12/03/crypto-algorithms)
- **3 Dec: Firefox will prefer P-384.** X25519MLKEM768 stays first. When a server can't negotiate it, Firefox will put P-384 ahead of X25519 and P-256. No version or date given. Mozilla calls the AI finding a substantial advance in classical (not quantum) cryptanalysis of at least one widely deployed public-key system. [Mozilla](https://blog.mozilla.org/en/mozilla/post-quantum-transition/)
- **3 and 4 Dec: Google Trust Services drops its P-256 intermediates.** It will revoke all of them on or before 15 March 2027, and may stop ECDSA issuance for a while until new P-384 or larger intermediates are in place. RSA issuance is unchanged. Coverage says this includes its widely used WE1 intermediate, which Google's posts don't name. *(secondary for WE1)* [CA defaults](https://developers.google.com/public-key-infrastructure/updates/december2026-issuing-ca-defaults.md.txt) (updated 7 Dec) · [Revocation](https://developers.google.com/public-key-infrastructure/updates/december2026-ecdsa-intermediate-revocation.md.txt)
- **4 Dec: Chrome will block P-256 CAs.** From 15 March 2027 (Chrome 164), Chrome blocks TLS chains to a public root that include a CA with an ECDSA P-256 key, whenever the certificates were issued. That is about 330 intermediates and 3 roots, covering roughly 25% of the TLS certificates Chrome trusts. Suggested replacements: P-384 or RSA-3072+. Site keys aren't affected for now. [CCADB post](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o)
- **4 Dec: Singapore CSA advisory.** No practical threat to ML-KEM or ML-DSA, and RSA and ECC remain the most vulnerable. Deadlines are unchanged: critical infrastructure by end of 2031, others by 2035. It asks for risk-based priorities and crypto-agility. [CSA](https://csa.gov.sg/alerts-and-advisories/advisories/ad-2026-020)
- **5 Dec: Anthropic and OpenAI joint statement.** While testing unreleased models, both found weaknesses "in the underlying mathematics" of some cryptography in use. These are the discoveries the US statement refers to. They don't affect NIST's post-quantum standards and are unrelated to the lattice papers. Methods aren't published. Both are moving their own migrations to the first half of 2027. [Anthropic](https://www.anthropic.com/news/joint-statement-cryptography)
- **5 Dec: OpenSSH changes ssh-keygen's default to ECDSA P-384.** Commit `5b63da2` makes `ssh-keygen` with no `-t` produce a P-384 key instead of Ed25519; a second commit changes the default signature algorithm order. Not in a release yet: 10.6p2 is still the latest. [Commit](https://github.com/openssh/openssh-portable/commit/5b63da24d393ec5f08ec4371e09b692fc86587a8)
- **7 Dec: NYT reports the weakness is in elliptic curves.** According to unnamed sources, Anthropic found it in October and OpenAI reproduced it in November. Some reports say it needs no quantum computer. The curve isn't named and the severity is unknown; the companies' own statement doesn't mention elliptic curves. *(secondary)* [The Block](https://www.theblock.co/news/web3/2026-12-08-anthropic-openai-weakness-elliptic-curve-cryptography-nyt-451185)
- **13 Dec: Hong Kong orders an inventory.** Government bureaus and departments must list their encrypted assets and the cryptography each system uses, as the first step toward post-quantum cryptography. No timetable. *(secondary)* [SCMP](https://www.scmp.com/news/hong-kong/society/article/3377884/hong-kong-weighs-move-post-quantum-cryptography-amid-ai-cyberthreat)
- **30 Dec: US follow-up statement from ODNI, ONCD, NSA, CISA and NIST.** It names the algorithms to move first, for the private sector too. [NSA](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/) · [CISA](https://www.cisa.gov/news-events/news/usg-follow-joint-statement-post-quantum-cryptography)
  - Most vulnerable, fix immediately: DSA, deprecated Diffie-Hellman groups (such as IKE groups 22, 23 and 24) and pairing-based elliptic curves.
  - Move quickly: prime-field elliptic curves other than P-384 and P-521, such as P-256 and Ed25519.
  - Move to NIST's post-quantum standards. Where a step in between is needed, use algorithms NIST still approves.
  - Among systems with the same algorithm and exposure, high-value ones go first. Also weigh data that must stay secret for long, keys that others trust, exposure to the internet and how long the move takes.
- **30 Dec: NIST brings its deadlines forward.** See above.

Chrome, Firefox, Let's Encrypt, OpenSSH and Google Trust Services were already moving from 256-bit curves to P-384. The 30 December statement now names those curves, but gives no details of the weakness or how severe it is.

### Also cited this month
- **OpenSSH 10.6 (6 Oct 2026)** added the post-quantum SSH key type `ssh-mldsa44-ed25519` (ML-DSA-44 with Ed25519), and sshd now warns by default about key exchange that isn't post-quantum. 10.6p2 (5 Nov) allows it for SSH certificate authorities. [Release notes](https://www.openssh.org/releasenotes.html)
- **Alice & Bob estimate (late Oct 2026):** about 22,600 cat qubits could break RSA-2048 in about 3 days. This is a resource estimate on the company's own assumptions, not a demonstration. [Coverage](https://aroundprague.cz/en/news/science/quantum-computer-with-22-593-cat-qubits-could-break-rsa-2048-in-3-14-days)

### Not confirmed
- A US requirement for post-quantum algorithms in purchases from 1 January: only in secondary sources.
- A cryptographic bill of materials due to CISA by 19 March 2027 under EO 14412: only in secondary sources. CISA has posted nothing on it (checked 14 Dec).

## How pqinventory maps to this

| Requirement | Source | pqinventory |
|---|---|---|
| Cryptographic inventory and discovery | EU roadmap, NIST IR 8547, OMB M-26-15, CISA, NCSC (2028), NSA | Scans files and computers for keys and certificates |
| Discovery of data in transit | CISA | `pqinventory probe` reads TLS and SSH handshakes |
| Prioritise by risk; "store now, decrypt later" first | EU roadmap, M-26-15, CSA | Classical key exchange is high; signatures are medium, except on small curves |
| RSA and ECC deprecated, then disallowed (2027 for small curves, 2032 for the rest) | NIST timelines | P-256 and Ed25519 are high, P-384 and RSA signing keys medium; ML-KEM, ML-DSA, SLH-DSA, LMS and XMSS are ok |
| P-256 CAs blocked in Chrome from 15 March 2027 | Chrome Root Program | Rated high (critical after that date), in file scans and the TLS probe |
| Post-quantum SSH keys | OpenSSH 10.6 | `ssh-mldsa44-ed25519` is rated ok |
