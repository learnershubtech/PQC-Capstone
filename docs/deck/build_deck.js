const pptxgen = require("pptxgenjs");
const pres = new pptxgen();
pres.layout = "LAYOUT_16x9";
pres.title = "Enterprise Quantum Readiness and Cryptographic Agility Platform";
pres.theme = { headFontFace: "Cambria", bodyFontFace: "Calibri" };
const NAVY="14213D", INK="1F2937", TEAL="0F8B8D", AMBER="E09F3E", RED="B23A48", MUTE="6B7280", PALE="EEF2F6", WHITE="FFFFFF";

pres.defineSlideMaster({ title: "LIGHT", background: { color: WHITE },
  objects: [{ text: { text: "Synthetic data · project-defined scoring · decision-support prototype", options: { x: 0.5, y: 5.25, w: 7, h: 0.25, fontSize: 10, color: MUTE, fontFace: "Calibri", margin: 0 } } }],
  slideNumber: { x: 9.0, y: 5.25, w: 0.5, h: 0.25, fontSize: 10, color: MUTE, align: "right" } });
pres.defineSlideMaster({ title: "DARK", background: { color: NAVY } });

function title(s, t, dark) { s.addText(t, { x: 0.5, y: 0.3, w: 9, h: 0.8, fontFace: "Cambria", fontSize: 28, bold: true, color: dark ? WHITE : NAVY, margin: 0, valign: "top" }); }
function notes(s, t) { s.addNotes(t); }
function card(s, x, y, w, h, head, body, accent) {
  s.addShape(pres.ShapeType.roundRect, { x, y, w, h, fill: { color: PALE }, line: { color: PALE }, rectRadius: 0.08 });
  s.addText(head, { x: x + 0.2, y: y + 0.12, w: w - 0.4, h: 0.4, fontSize: 16, bold: true, color: accent || NAVY, margin: 0 });
  s.addText(body, { x: x + 0.2, y: y + 0.55, w: w - 0.4, h: h - 0.65, fontSize: 15, color: INK, margin: 0, valign: "top" });
}
function stat(s, x, y, w, big, label, color) {
  s.addText(big, { x, y, w, h: 0.9, fontFace: "Cambria", fontSize: 44, bold: true, color: color || TEAL, margin: 0 });
  s.addText(label, { x, y: y + 0.9, w, h: 0.6, fontSize: 14, color: INK, margin: 0, valign: "top" });
}

// 1 title
let s = pres.addSlide({ masterName: "DARK" });
s.addText("Enterprise Quantum Readiness and Cryptographic Agility Platform", { x: 0.6, y: 1.2, w: 8.8, h: 1.6, fontFace: "Cambria", fontSize: 38, bold: true, color: WHITE, margin: 0, valign: "top" });
s.addText("A decision-support prototype for banking security and architecture panels", { x: 0.6, y: 2.95, w: 8.8, h: 0.5, fontSize: 18, color: "CBD5E1", margin: 0 });
s.addText("Synthetic data · Not a compliance tool · Project-defined scoring", { x: 0.6, y: 4.3, w: 8.8, h: 0.4, fontSize: 14, bold: true, color: AMBER, margin: 0 });
notes(s, "Set expectations: this plans and evidences; it does not change systems or certify anything. All figures are synthetic.");

// 2 problem
s = pres.addSlide({ masterName: "LIGHT" }); title(s, "The problem: where, who depends, what first");
card(s, 0.5, 1.5, 2.9, 3.3, "Quantum risk", "Public-key cryptography (TLS key exchange, certificates, signatures) could be broken by a large enough quantum computer.", RED);
card(s, 3.55, 1.5, 2.9, 3.3, "Harvest now, decrypt later", "Data captured today under quantum-vulnerable key exchange may be readable later. Long-lived, sensitive data is the exposure.", AMBER);
card(s, 6.6, 1.5, 2.9, 3.3, "The enterprise problem", "Finding the cryptography, mapping dependencies, choosing an order, and proving each step to auditors.", TEAL);
notes(s, "The hard part is not the algorithm. It is inventory, dependencies, sequencing and evidence.");

// 3 NIST
s = pres.addSlide({ masterName: "LIGHT" }); title(s, "What NIST has standardised (August 2024)");
[["FIPS 203", "ML-KEM", "Key establishment"], ["FIPS 204", "ML-DSA", "Digital signatures"], ["FIPS 205", "SLH-DSA", "Hash-based signatures"]].forEach((r, i) => {
  const x = 0.5 + i * 3.05;
  s.addShape(pres.ShapeType.roundRect, { x, y: 1.4, w: 2.9, h: 2.4, fill: { color: NAVY }, line: { color: NAVY }, rectRadius: 0.08 });
  s.addText(r[0], { x: x + 0.2, y: 1.55, w: 2.5, h: 0.4, fontSize: 14, color: "CBD5E1", margin: 0 });
  s.addText(r[1], { x: x + 0.2, y: 2.0, w: 2.5, h: 0.7, fontFace: "Cambria", fontSize: 30, bold: true, color: WHITE, margin: 0 });
  s.addText(r[2], { x: x + 0.2, y: 2.9, w: 2.5, h: 0.6, fontSize: 16, color: AMBER, margin: 0, valign: "top" });
});
s.addText("Other items (transition timelines, backup KEM, additional signatures) must be checked against primary NIST sources. This project does not rely on them.", { x: 0.5, y: 4.1, w: 9, h: 0.8, fontSize: 14, color: MUTE, margin: 0, valign: "top" });
notes(s, "Be careful to separate what is final from what is draft. Weights and thresholds in this platform are NOT NIST requirements.");

// 4 approach
s = pres.addSlide({ masterName: "LIGHT" }); title(s, "Approach: evidence-first, human-governed");
const steps = ["Inventory", "Risk", "Dependencies", "Policy", "Pilot evidence", "Approval", "Audit"];
steps.forEach((t, i) => {
  const x = 0.5 + i * 1.3;
  s.addShape(pres.ShapeType.roundRect, { x, y: 1.5, w: 1.18, h: 0.9, fill: { color: i === 5 ? AMBER : TEAL }, line: { color: WHITE }, rectRadius: 0.08 });
  s.addText(t, { x, y: 1.5, w: 1.18, h: 0.9, fontSize: 13, bold: true, color: WHITE, align: "center", valign: "middle", margin: 0 });
});
s.addText([{ text: "Fail closed. ", options: { bold: true } }, { text: "No auth configured means 503, not open access.", options: { breakLine: true } },
  { text: "No readiness without evidence. ", options: { bold: true } }, { text: "Readiness is recorded per dimension and never rolled up to \"ready\".", options: { breakLine: true } },
  { text: "AI advises, humans decide. ", options: { bold: true } }, { text: "A different person approves, and every step is audited." }],
  { x: 0.5, y: 2.9, w: 9, h: 1.9, fontSize: 16, color: INK, margin: 0, valign: "top", paraSpaceAfter: 10 });
notes(s, "Principles, not features. Each is enforced in code and covered by tests.");

// 5 architecture
s = pres.addSlide({ masterName: "LIGHT" }); title(s, "Architecture at a glance");
const boxes = [["Keycloak", "OIDC identity, 3 roles", 0.5, 1.4], ["FastAPI services", "57 routes: inventory, risk, PKI, PQC, AI, portfolio, audit", 3.55, 1.4], ["SQLite", "Target: PostgreSQL. Field-level AES-GCM on 5 columns", 6.6, 1.4], ["PQC libraries", "cryptography (ML-KEM, ML-DSA), OpenSSL 3.5 (SLH-DSA, TLS)", 3.55, 3.2], ["Audit log", "Hash chain plus signed ML-DSA-65 checkpoints", 6.6, 3.2], ["LLM (off by default)", "Offline rules by default; Claude opt-in", 0.5, 3.2]];
boxes.forEach(b => card(s, b[2], b[3], 2.9, 1.6, b[0], b[1], NAVY));
notes(s, "Full diagrams are in docs/enterprise-architecture.md (10 diagrams, 10 decision records).");

// 6 risk demo
s = pres.addSlide({ masterName: "LIGHT" }); title(s, "Where to start: ranked risk, visible arithmetic");
s.addChart(pres.charts.BAR, [{ name: "Risk score", labels: ["Payment API", "Customer DB", "HR app", "Dev app"], values: [92.25, 86.5, 58.0, 18.5] }],
  { x: 0.5, y: 1.3, w: 5.4, h: 3.7, barDir: "bar", chartColors: [TEAL], showValue: true, dataLabelFormatCode: "0.00", dataLabelPosition: "outEnd", dataLabelColor: INK, dataLabelFontSize: 12, dataLabelFontFace: "Calibri",
    catAxisLabelColor: INK, catAxisLabelFontSize: 12, catAxisLabelFontFace: "Calibri", catAxisOrientation: "maxMin", valAxisHidden: true, valGridLine: { style: "none" }, catGridLine: { style: "none" }, valAxisMaxVal: 110, showLegend: false });
stat(s, 6.3, 1.3, 3.2, "92.25", "Payment API: Critical", RED);
stat(s, 6.3, 2.8, 3.2, "63.81", "Average across the four assets");
s.addText("Weights 0.35 / 0.30 / 0.20 / 0.15 are project-defined.", { x: 6.3, y: 4.3, w: 3.2, h: 0.6, fontSize: 12, color: MUTE, margin: 0, valign: "top" });
notes(s, "Show the explanation text for one score. The harvest-now-decrypt-later screen (lifetime >= 70, sensitivity >= 70, quantum-vulnerable key establishment) flags the Payment API and Customer Database.");

// 7 deps and PKI
s = pres.addSlide({ masterName: "LIGHT" }); title(s, "Dependencies: the blast radius of a change");
const g = [["Gateway", 0.6, 1.5], ["App", 3.1, 1.5], ["Identity provider", 5.6, 1.5], ["Customer DB", 3.1, 3.3], ["Partner API", 0.6, 3.3]];
g.forEach(n => { s.addShape(pres.ShapeType.roundRect, { x: n[1], y: n[2], w: 2.0, h: 0.8, fill: { color: n[0] === "Partner API" ? AMBER : NAVY }, line: { color: WHITE }, rectRadius: 0.08 }); s.addText(n[0], { x: n[1], y: n[2], w: 2.0, h: 0.8, fontSize: 14, bold: true, color: WHITE, align: "center", valign: "middle", margin: 0 }); });
[[2.6, 1.9, 3.1, 1.9], [5.1, 1.9, 5.6, 1.9], [4.1, 2.3, 4.1, 3.3], [1.6, 2.3, 1.6, 3.3]].forEach(l => s.addShape(pres.ShapeType.line, { x: l[0], y: l[1], w: l[2] - l[0], h: l[3] - l[1], line: { color: MUTE, width: 2, endArrowType: "triangle" } }));
card(s, 7.8, 1.5, 1.7, 3.0, "Impact", "Customer DB change reaches App and Gateway.", TEAL);
s.addText("Synthetic scenario C. The gateway also trusts the identity provider (not drawn). Only recorded edges count; an empty graph means \"not recorded\".", { x: 0.5, y: 4.55, w: 7.1, h: 0.5, fontSize: 12, color: MUTE, margin: 0, valign: "top" });
notes(s, "The partner endpoint is outside bank control: the platform can only record that support is unknown. Legacy CA findings and PKI readiness per dimension are in docs/pki-migration.md.");

// 8 PQC
s = pres.addSlide({ masterName: "LIGHT" }); title(s, "PQC on maintained software, checked vs NIST");
stat(s, 0.5, 1.3, 2.9, "170/170", "NIST ACVP vectors passed (key generation and signature verification)");
stat(s, 3.55, 1.3, 2.9, "TLS 1.3", "Loopback handshake: X25519MLKEM768 key exchange, ML-DSA-65 certificate");
stat(s, 6.6, 1.3, 2.9, "0", "Crypto primitives written by us; maintained libraries only", AMBER);
s.addText([{ text: "Not claimed: ", options: { bold: true } }, { text: "FIPS 140-3 validation, peer interoperability, ML-KEM encapsulation or SLH-DSA vector coverage. Benchmarks are indicative only." }],
  { x: 0.5, y: 3.7, w: 9, h: 1.0, fontSize: 15, color: INK, margin: 0, valign: "top" });
notes(s, "Passing vectors is evidence about the library for those cases, not a validation certificate. Details in docs/pqc-crosscheck.md.");

// 9 AI
s = pres.addSlide({ masterName: "LIGHT" }); title(s, "AI under control (Scenario E)");
["Facts with sources", "Approved documents only", "Guardrails", "Pending recommendation", "Different person approves"].forEach((t, i) => {
  const x = 0.5 + i * 1.8;
  s.addShape(pres.ShapeType.roundRect, { x, y: 1.4, w: 1.65, h: 1.1, fill: { color: i === 4 ? AMBER : NAVY }, line: { color: WHITE }, rectRadius: 0.08 });
  s.addText(t, { x, y: 1.4, w: 1.65, h: 1.1, fontSize: 13, bold: true, color: WHITE, align: "center", valign: "middle", margin: 0 });
});
card(s, 0.5, 2.9, 4.4, 2.0, "Shown live", "A hostile document is quarantined. Self-approval is refused. Approval is audited under a real identity.", TEAL);
card(s, 5.1, 2.9, 4.4, 2.0, "Not proven", "Answer quality is unmeasured. The Claude provider has been tested with a stand-in client only.", RED);
notes(s, "Heuristic injection detection is not relied on alone: independent output validation plus a human decision.");

// 10 roadmap
s = pres.addSlide({ masterName: "LIGHT" }); title(s, "Roadmap: four waves, no dates or costs");
[["Wave 0", "Evidence", "Attach configuration evidence, link certificates, record CA readiness"], ["Wave 1", "Pilot", "Test and Development only, under policy profile B or C"], ["Wave 2", "Validate", "Pre-production validation with peers and HSM support"], ["Wave 3", "Production", "Separately approved change; nothing is placed here by default"]].forEach((w, i) => {
  const x = 0.5 + i * 2.28;
  s.addShape(pres.ShapeType.roundRect, { x, y: 1.4, w: 2.15, h: 3.4, fill: { color: i === 3 ? "FBE9E7" : PALE }, line: { color: i === 3 ? RED : PALE }, rectRadius: 0.08 });
  s.addText(w[0], { x: x + 0.15, y: 1.55, w: 1.85, h: 0.3, fontSize: 13, color: MUTE, margin: 0 });
  s.addText(w[1], { x: x + 0.15, y: 1.9, w: 1.85, h: 0.5, fontFace: "Cambria", fontSize: 24, bold: true, color: i === 3 ? RED : NAVY, margin: 0 });
  s.addText(w[2], { x: x + 0.15, y: 2.6, w: 1.85, h: 2.0, fontSize: 14, color: INK, margin: 0, valign: "top" });
});
notes(s, "Production PQC is a governed admin setting, off by default, requiring an approval reference.");

// 11 security
s = pres.addSlide({ masterName: "LIGHT" }); title(s, "Security and DevSecOps posture");
stat(s, 0.5, 1.3, 2.1, "24", "threats modelled");
stat(s, 2.75, 1.3, 2.1, "26", "controls; 1 not implemented");
stat(s, 5.0, 1.3, 2.1, "308", "tests, 95.9% coverage");
stat(s, 7.25, 1.3, 2.3, "89/89", "live checks, all 57 routes, real Keycloak tokens");
card(s, 0.5, 3.0, 9.0, 1.95, "Gaps stated plainly", "GitHub workflows have never run. About 44 unfixed base-image HIGH findings. Encryption at rest covers five columns only. Audit protection needs checkpoints exported outside the app.", RED);
notes(s, "Gates: ruff, bandit, pip-audit, coverage >= 90%, Trivy. Verified locally, not on hosted CI.");

// 12 limits & ask
s = pres.addSlide({ masterName: "DARK" }); title(s, "Limits and the ask", true);
s.addText([
  { text: "Manual data entry; dependency edges entered by people", options: { bullet: true, breakLine: true } },
  { text: "SQLite prototype; no discovery connectors; static dashboard", options: { bullet: true, breakLine: true } },
  { text: "AI quality unmeasured; no live Claude call yet; no live bank data", options: { bullet: true, breakLine: true } },
  { text: "Next: PostgreSQL and whole-database encryption, discovery, live dashboard", options: { bullet: true } }],
  { x: 0.5, y: 1.3, w: 9, h: 2.0, fontSize: 16, color: "E5E7EB", margin: 0, valign: "top", paraSpaceAfter: 6 });
s.addText("Which asset class should be piloted first, and who owns CA readiness evidence?", { x: 0.5, y: 3.7, w: 9, h: 1.0, fontFace: "Cambria", fontSize: 24, bold: true, color: AMBER, margin: 0, valign: "top" });
notes(s, "Likely questions: why not just turn PQC on (support differs per product and must be evidenced); what is NOT proven (interoperability, FIPS validation, AI quality, hosted CI). See docs/executive-presentation.md for the Q&A table.");

pres.writeFile({ fileName: "deck.pptx" }).then(() => console.log("ok"));
