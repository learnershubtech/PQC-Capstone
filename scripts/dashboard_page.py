"""Render the executive dashboard as a multi-pane, policy-focused HTML page (static, SYNTHETIC data).

Every number comes from the API payloads passed in; the "insights" are plain rules over those numbers, not model output.
The policy lens evaluates each asset's CURRENT algorithms and environment against the project-defined crypto profiles
(policies/crypto-profiles.json). Those profiles are project policy, NOT NIST requirements.
"""
import html
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Pane palette: one hue per pane, each with a dark tone (header/accent) and a light tint (body). Meaning is never carried by
# colour alone: every status also has a text label or symbol.
CSS = """
:root{--ink:#16202e;--mute:#566377;--bg:#eef1f6;
--indigo:#3b4cca;--indigo-t:#e8eafc;--teal:#0f766e;--teal-t:#dff4f1;--violet:#6d3fc0;--violet-t:#efe8fb;
--rose:#b02a6b;--rose-t:#fbe6f0;--blue:#1769aa;--blue-t:#e1eefa;--green:#2f7d32;--green-t:#e5f3e5;--slate:#475569;--slate-t:#e9edf2;
--crit:#b3261e;--high:#d9480f;--med:#b7791f;--low:#2f7d32}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.45 system-ui,-apple-system,Segoe UI,sans-serif}
header{background:linear-gradient(120deg,#1b2559,#3b4cca 55%,#0f766e);color:#fff;padding:1.4rem 2rem}
header h1{margin:0 0 .2rem;font-size:1.5rem}header p{margin:.2rem 0;opacity:.92}
.banner{display:inline-block;background:#fff3cd;color:#5c4400;border-radius:6px;padding:.3rem .7rem;font-weight:600;margin-top:.5rem}
main{max-width:1280px;margin:0 auto;padding:1.2rem}
.grid{display:grid;grid-template-columns:repeat(12,1fr);gap:1rem}
.pane{border-radius:12px;overflow:hidden;background:#fff;border:1px solid #d5dbe5;box-shadow:0 1px 3px rgba(20,30,50,.08)}
.pane>h2{margin:0;padding:.55rem .9rem;font-size:.95rem;letter-spacing:.02em;color:#fff}
.pane>.body{padding:.9rem}
.s12{grid-column:span 12}.s8{grid-column:span 8}.s7{grid-column:span 7}.s6{grid-column:span 6}.s5{grid-column:span 5}.s4{grid-column:span 4}
@media(max-width:900px){.s8,.s7,.s6,.s5,.s4{grid-column:span 12}}
.indigo>h2{background:var(--indigo)}.indigo>.body{background:var(--indigo-t)}
.teal>h2{background:var(--teal)}.teal>.body{background:var(--teal-t)}
.violet>h2{background:var(--violet)}.violet>.body{background:var(--violet-t)}
.blue>h2{background:var(--blue)}.blue>.body{background:var(--blue-t)}
.rose>h2{background:var(--rose)}.rose>.body{background:var(--rose-t)}
.green>h2{background:var(--green)}.green>.body{background:var(--green-t)}
.slate>h2{background:var(--slate)}.slate>.body{background:var(--slate-t)}
.risk>h2{background:linear-gradient(90deg,var(--crit),var(--high),var(--med),var(--low))}
.kpis{display:grid;grid-template-columns:repeat(6,1fr);gap:.6rem}
@media(max-width:900px){.kpis{grid-template-columns:repeat(2,1fr)}}
.kpi{background:#fff;border-radius:8px;padding:.6rem .7rem;border:1px solid #cfd6f2}.kpi small{color:var(--mute);display:block}
.kpi b{font-size:1.55rem}
.insight{background:#fff;border-radius:8px;padding:.55rem .75rem;margin:.45rem 0;border:1px solid #d5dbe5}
.insight b{display:block;font-size:.8rem;text-transform:uppercase;letter-spacing:.05em;color:var(--mute)}
table{border-collapse:collapse;width:100%;background:#fff;border-radius:6px;overflow:hidden;font-size:.9rem}
th,td{padding:.35rem .5rem;border-bottom:1px solid #e3e7ee;text-align:left;vertical-align:top}th{background:#f3f5f9;font-size:.78rem;text-transform:uppercase;letter-spacing:.04em;color:var(--mute)}
.bar{height:.7rem;border-radius:4px;background:#e3e7ee;min-width:90px}.bar i{display:block;height:100%;border-radius:4px}
.chip{display:inline-block;border-radius:999px;padding:.1rem .6rem;font-size:.78rem;font-weight:600;color:#fff}
.c-Critical{background:var(--crit)}.c-High{background:var(--high)}.c-Medium{background:var(--med)}.c-Low{background:var(--low)}
.ok{background:#2f7d32}.no{background:#8a3b3b}.off{background:#64748b}.warn{background:#b7791f}
.seg{display:flex;height:1.6rem;border-radius:6px;overflow:hidden;margin:.4rem 0}.seg span{color:#fff;font-size:.78rem;font-weight:700;display:flex;align-items:center;justify-content:center}
.pol td.cell{text-align:center;font-weight:700;cursor:help}
.cell.y{background:#cdebd0;color:#1e5a21}.cell.n{background:#f4d6d3;color:#7a1f19}
.legend{color:var(--mute);font-size:.82rem;margin:.4rem 0 0}
details.qa{background:#fff;border:1px solid #ecc3d8;border-radius:8px;padding:.5rem .75rem;margin:.45rem 0}
details.qa summary{cursor:pointer;font-weight:700}details.qa p{margin:.4rem 0}code,pre{background:#f1f3f7;border-radius:4px;padding:.1rem .3rem}
pre{padding:.5rem .7rem;overflow:auto}
ul.cav{margin:.2rem 0 0 1.1rem;padding:0}footer{max-width:1280px;margin:0 auto;padding:0 1.2rem 2rem;color:var(--mute);font-size:.82rem}
"""


def e(x):
    return html.escape(str(x))


def chip(text, cls):
    return f'<span class="chip {cls}">{e(text)}</span>'


def pane(title, cls, span, body):
    return f'<section class="pane {cls} {span}"><h2>{e(title)}</h2><div class="body">{body}</div></section>'


def insight(label, text):
    return f'<div class="insight"><b>{e(label)}</b>{text}</div>'


def policy_matrix(assets, profiles, evaluate, production_pqc_enabled):
    """Rows: assets. Columns: profiles. A cell is a yes only if the profile permits the asset's CURRENT algorithms in its
    CURRENT environment. The tooltip carries the engine's own reasons."""
    ids = sorted(profiles)
    fit = {pid: 0 for pid in ids}
    rows = []
    for a in assets:
        cells = []
        for pid in ids:
            d = evaluate(profile_id=pid, environment=a["environment"], key_establishment=a["key_establishment"],
                         signature_algorithm=a["signature_algorithm"], production_pqc_enabled=production_pqc_enabled)
            fit[pid] += bool(d.allowed)
            tip = "; ".join(d.reasons)
            cells.append(f'<td class="cell {"y" if d.allowed else "n"}" title="{e(tip)}">{"✓ fits" if d.allowed else "✗ no"}</td>')
        rows.append(f"<tr><td><b>{e(a['asset_id'])}</b><br><small>{e(a['environment'])} · {e(a['key_establishment'])} / "
                    f"{e(a['signature_algorithm'])}</small></td>{''.join(cells)}</tr>")
    head = "".join(f"<th>Profile {e(p)}<br><small>{e(profiles[p]['name'])}</small></th>" for p in ids)
    return f'<table class="pol"><thead><tr><th>Asset (current state)</th>{head}</tr></thead><tbody>{"".join(rows)}</tbody></table>', fit


def build(dash, road, assets, profiles, evaluate, chat_qa=()):
    risk, gov, inv, pki = dash["risk"], dash["governance"], dash["inventory"], dash["pki"]
    hndl = dash["harvest_now_decrypt_later"]["flagged_assets"]
    total = inv["total_assets"] or 1
    prod_pqc = bool(gov["production_pqc_enabled"])

    matrix, fit = policy_matrix(assets, profiles, evaluate, prod_pqc)
    pqc_ids = [p for p in profiles if profiles[p]["pqc"]]
    classical_ids = [p for p in profiles if not profiles[p]["pqc"]]
    fit_classical = max((fit[p] for p in classical_ids), default=0)
    fit_pqc = sum(fit[p] for p in pqc_ids)

    kpis = [("Assets", inv["total_assets"]), ("Average risk", risk["average_score"]), ("HNDL-flagged", len(hndl)),
            ("No evidence", len(inv["assets_without_evidence"])), ("High PKI findings", pki["findings_by_severity"].get("High", 0)),
            ("Audit chain", "valid" if gov["audit_chain_valid"] else "BROKEN")]
    kpi_html = "".join(f'<div class="kpi"><small>{e(k)}</small><b>{e(v)}</b></div>' for k, v in kpis)

    # ---- focus insights: rules over the numbers above, never model output
    ins = [insight("Policy posture", f"{fit_classical} of {inv['total_assets']} assets fit the classical profile today; "
                   f"{fit_pqc} fit any PQC pilot profile. Production PQC is {'ENABLED' if prod_pqc else 'off (governed admin setting)'}.")]
    if hndl:
        ins.append(insight("Harvest-now-decrypt-later focus", f"{len(hndl)} asset(s) meet the project screen: {e(', '.join(hndl))}. "
                           "This is a prioritisation screen, not proof of exposure."))
    gaps = len(inv["assets_without_evidence"])
    if gaps:
        ins.append(insight("Evidence gate", f"{gaps} of {inv['total_assets']} assets have no evidence, so they stay in Wave 0 "
                           "(establish evidence) before any pilot."))
    ins_html = "".join(ins)

    # ---- risk pane
    cats = ["Critical", "High", "Medium", "Low"]
    by = risk["by_category"]
    seg = "".join(f'<span class="c-{c}" style="width:{100 * by.get(c, 0) / total:.1f}%">{by.get(c, 0)} {c}</span>' for c in cats if by.get(c, 0))
    top = "".join(
        f"<tr><td>{r['rank']}</td><td><b>{e(r['asset_id'])}</b><br><small>{e(r['application'])}</small></td>"
        f"<td>{chip(r['category'], 'c-' + r['category'])}</td>"
        f'<td><div class="bar"><i class="c-{e(r["category"])}" style="width:{r["score"]:.0f}%"></i></div>{r["score"]}</td>'
        f"<td>{e(r['complexity_band'])}</td></tr>" for r in risk["top_risks"])
    risk_html = (f'<div class="seg">{seg}</div><table><thead><tr><th>#</th><th>Asset</th><th>Category</th><th>Score</th>'
                 f'<th>Migration complexity</th></tr></thead><tbody>{top}</tbody></table>'
                 '<p class="legend">Scores use project-defined weights (0.35/0.30/0.20/0.15); they are not NIST requirements.</p>')

    # ---- policy pane
    prof_rows = "".join(f"<tr><td><b>{e(p)}</b> · {e(profiles[p]['name'])}</td><td>{'PQC' if profiles[p]['pqc'] else 'Classical'}</td>"
                        f"<td>{e(', '.join(profiles[p]['environments']))}</td><td>{fit[p]}/{inv['total_assets']}</td></tr>" for p in sorted(profiles))
    policy_html = (matrix + '<p class="legend">✓ = the profile permits this asset\'s <i>current</i> algorithms in its <i>current</i> '
                   'environment. Hover a cell for the policy engine\'s reasons. Profiles are project-defined, not NIST controls.</p>'
                   f'<table style="margin-top:.6rem"><thead><tr><th>Profile</th><th>Type</th><th>Environments</th><th>Assets fitting</th></tr></thead>'
                   f'<tbody>{prof_rows}</tbody></table>')

    # ---- HNDL pane
    hndl_html = (f'<p style="margin:.1rem 0"><b>{len(hndl)}</b> flagged</p>'
                 + "".join(chip(h, "warn") + " " for h in hndl)
                 + f'<p class="legend">{e(dash["harvest_now_decrypt_later"]["screen"])}</p>')

    # ---- evidence / roadmap pane
    waves = "".join(f"<tr><td>{e(w['wave'])}</td><td>{len(w['assets'])}</td></tr>" for w in road["waves"])
    road_html = ('<table><thead><tr><th>Wave</th><th>Assets</th></tr></thead><tbody>' + waves + '</tbody></table>'
                 '<p class="legend">Sequencing only; no dates or costs are estimated. Waves are evidence-gated.</p>')

    # ---- governance pane
    enc = gov.get("encryption_at_rest", {}).get("field_level_encryption", "unknown")
    ck = gov.get("audit_checkpoint", {})
    controls = [("Audit chain", gov["audit_chain_valid"], "valid", "broken"),
                ("Signed checkpoints", ck.get("signing_configured"), "configured", "not configured"),
                ("Field encryption", enc == "enabled", "enabled", "disabled"),
                ("Production PQC", not prod_pqc, "off (safe default)", "ON")]
    ctl = "".join(f"<tr><td>{e(n)}</td><td>{chip(on if good else off, 'ok' if good else 'warn')}</td></tr>" for n, good, on, off in controls)
    gov_html = (f"<table><tbody>{ctl}</tbody></table><p class='legend'>{e(gov['audit_events'])} audit events · AI recommendations "
                f"{e(gov['ai_recommendations'])} · knowledge docs {e(gov['knowledge_documents'])}</p>")

    # ---- dependencies pane
    dep = dash["dependencies"]
    most = ", ".join(f"{m['asset_id']} ({m['transitive_dependents']})" for m in dep["most_depended_on"][:3]) if dep["most_depended_on"] else "none recorded"
    dep_html = (f"<p style='margin:.1rem 0'><b>{dep['recorded_edges']}</b> recorded edges · cycles: <b>{len(dep['circular_dependencies'])}</b></p>"
                f"<p style='margin:.2rem 0'>Most depended on: {e(most)}</p><p class='legend'>{e(dep['note'])}</p>")

    qa_items = "".join(
        f"<details class='qa'{' open' if i == 0 else ''}><summary>{e(q['question'])}</summary><p>{e(q['answer'])}</p>"
        f"<p class='legend'>Confidence: <b>{e(q['confidence'])}</b> · provider: {e(q['provider'])}"
        f"{' (no LLM)' if not q['is_llm'] else ''} · facts: {e(', '.join(f['id'] for f in q['facts_used']))}"
        f"{' · references: ' + e(', '.join(c['id'] + ' ' + c['title'] for c in q['citations'])) if q['citations'] else ''}</p></details>"
        for i, q in enumerate(chat_qa))
    chat_html = (qa_items or "<p>No recorded questions.</p>") + (
        "<p class='legend'>Recorded from <code>POST /ai/chat</code> with the offline provider (deterministic, sends nothing "
        "anywhere). Answers cite fact ids and approved reference documents, pass the same guardrails as AI assessments, and are "
        "not stored. This static page cannot take new questions; ask live with <code>python scripts/chat_cli.py</code>. "
        "Model-backed answers (Claude, or a local Ollama model) are opt-in and fall back to this provider when the guardrails "
        "reject them.</p>")

    cav = "<ul class='cav'>" + "".join(f"<li>{e(c)}</li>" for c in dash["caveats"]) + "</ul>"

    body = "".join([
        pane("Enterprise posture", "indigo", "s12", f'<div class="kpis">{kpi_html}</div>'),
        pane("Focus insights", "indigo", "s5", ins_html),
        pane("Policy lens · crypto-agility profiles", "teal", "s7", policy_html),
        pane("Risk heat", "risk", "s7", risk_html),
        pane("Harvest-now-decrypt-later", "violet", "s5", hndl_html + f"<h3 style='margin:.8rem 0 .2rem;font-size:.9rem'>Dependencies</h3>{dep_html}"),
        pane("Evidence-gated roadmap", "blue", "s6", road_html),
        pane("Governance controls", "green", "s6", gov_html),
        pane("Analyst chat · RAG over recorded facts and approved documents", "rose", "s12", chat_html),
        pane("Caveats and limits", "slate", "s12", cav),
    ])
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>PQC Readiness - Enterprise Focus Insights (synthetic)</title><style>{CSS}</style></head><body>'
            f'<header><h1>Enterprise Quantum Readiness · Policy &amp; Focus Insights</h1><p>{e(dash["headline"])}</p>'
            f'<span class="banner">{e(dash["data_label"])} Generated {e(dash["generated_on"])}.</span></header>'
            f'<main><div class="grid">{body}</div></main>'
            f'<footer>Static page generated from <code>GET /portfolio/dashboard</code>, <code>/portfolio/roadmap</code> and '
            f'<code>/assets</code> by <code>scripts/run_scenarios.py</code>. Insights are rule-based text over those numbers.</footer>'
            f'</body></html>')
