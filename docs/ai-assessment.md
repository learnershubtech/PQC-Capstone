# AI-Assisted Assessment (Phase 7)

> The AI layer **advises**; humans decide; nothing is applied automatically. Output is only as good
> as the inventory it reads, and guardrails reduce - they do not remove - the risk of wrong or
> manipulated output.

## 1. Flow
```mermaid
flowchart LR
  DB[(Inventory, risk, PKI, evidence, policy)] --> CTX[Fact base F1..Fn + assumptions A1..An + deterministic missing evidence]
  KB[(Approved knowledge base)] --> RET[BM25 retrieval K1..Kn]
  CTX --> PRV{Provider}
  RET --> PRV
  PRV -->|offline-rules default / fallback| OUT[Draft]
  PRV -->|Claude, opt-in| OUT
  OUT --> GR[Guardrails]
  GR -->|fail| FB[Fallback to offline rules + reason recorded]
  GR -->|pass| REC[Recommendation: pending_review]
  FB --> REC
  REC --> H[Human decision: admin, not the requester]
  H --> AUD[(Audit log)]
```

## 2. Facts, assumptions, recommendations
| Layer | Source | Who may write it |
|---|---|---|
| Facts (`F1..`) | Database and rule engines, each with a `source` (asset, risk assessment, certificate chain, policy-engine result, evidence) | The platform only |
| Missing evidence (`ME-..`) | Deterministic checks (no evidence, no certificate links, CA readiness incomplete, ...) | The platform only; blocking items cannot be omitted |
| Assumptions (`A1..`) | Fixed project assumptions (scores are project-defined and unverified; inventory is not independently observed; algorithm names are not evidence) | The platform only |
| Narrative and recommendations | Offline rules or the model | Must reference fact ids; cannot add facts |

## 3. Knowledge base (RAG)
- Sources: this repository's reviewed docs and policy profiles (`POST /ai/knowledge/seed`, fixed
  path allow-list) and documents submitted by analysts.
- **Nothing is retrievable until an admin approves it**, and the approver cannot be the submitter.
- **NIST publications are not bundled.** The seeded `docs/nist-standards.md` is a project-authored
  summary, labelled `project-doc`. To ground answers in the official text, submit it with
  `source_type: nist-publication` and the NIST URL/number in `source_ref` (FIPS 203/204/205 are
  public U.S. government publications). The platform records provenance but does not verify it.
- Retrieval is lexical BM25 over approved chunks - transparent and dependency-free. Embeddings are
  a later upgrade behind the same `search()` interface.

### Prompt-injection defences (defence in depth)
1. Invisible/control characters stripped; their presence is reported.
2. Heuristic scan (instruction override, role hijack, fake chat markup, tool/command demands,
   approval bypass, exfiltration links, secret requests, encoded blobs). **High** findings
   **quarantine** the document; approving it needs `acknowledge_findings` plus a note.
3. Passages reach a model only inside `<untrusted_document>` tags with closing tags neutralised,
   under a system prompt that says to treat them as data.
4. Output validation does not trust the model at all (next section), so a successful injection still
   cannot create dependencies, overclaims, links or automatic actions.
5. Human approval of every recommendation and every document.

Pattern scanning is a heuristic and can be evaded; layers 3-5 are what actually bound the damage.

## 4. Guardrails (applied to every provider)
Strict schema (unknown keys rejected); every recommendation cites >=1 existing fact id; citations
only to retrieved passages; assumption and missing-evidence ids must exist and blocking gaps cannot
be dropped; suggested phase cannot exceed what the evidence allows (Phase 3 needs production PQC
enabled **and** no blocking gaps); identifiers must exist in the fact base; algorithm names must be
in the registry catalogue; overclaim phrases ("quantum-safe", "fully compliant", "guaranteed",
"production-ready", "zero risk", ...) rejected unless negated; implied automatic changes rejected;
URLs, images and tag markup rejected. If the model output fails, the platform **falls back to the
offline rules** and records why - the draft is never silently "fixed".

## 5. Providers (provider-independent layer)
| Provider | LLM | Data leaves the platform | Default |
|---|---|---|---|
| `offline-rules` | No | No | Yes; also the fallback |
| `anthropic` (Claude, official Python SDK) | Yes | **Yes** - the fact base and up to four retrieved passages | **Disabled** |
| `ollama` (a local model served by Ollama) | Yes | No, while the endpoint is loopback (the default) | **Disabled** |

Enabling Claude is an operator decision: set `PQC_AI_EXTERNAL_ENABLED=true`, provide credentials
(`ant auth login`, or `ANTHROPIC_API_KEY`) and optionally `PQC_AI_MODEL` (default `claude-opus-5-5`).
Review data classification first: facts include application names, owners and configuration. Each
external call is audited with a SHA-256 and size of what was sent. The Claude request enables the
API's server-side refusal fallback (`fallbacks: "default"`); a refusal or any error falls back to
the offline rules. Usage is billed to the Anthropic account used.

### Local model (Ollama)
Opt in with `PQC_AI_LOCAL_ENABLED=true` and name a model you have pulled with `PQC_OLLAMA_MODEL` (see `ollama list`).
The endpoint defaults to `http://127.0.0.1:11434` (`PQC_OLLAMA_URL`). A non-loopback endpoint is refused unless
`PQC_OLLAMA_ALLOW_REMOTE=true` (that would send the fact base to another host). Requests use no proxy, follow no
redirects, have a timeout and a response size cap. Each call is audited as `ai.local_model_call` with a SHA-256 and size of
what was sent. Output goes through the same guardrails as Claude's; failure falls back to the offline rules.

The request sets the context window explicitly (`PQC_OLLAMA_NUM_CTX`, default 8192) because Ollama's default of 4096 can silently
truncate the start of a long prompt, where the instructions are. **The measurement below was taken BEFORE this setting existed**
(default 4096 context; the prompts were about 3,000 tokens, close to the limit), so it may understate what the model can do.

**Measured on 2026-12-19 (real calls, Apple-silicon laptop, `llama3.1:latest`, 4.9 GB):** 7 assessments across the four
synthetic assets took 19-30 s each. **1 of 7 outputs passed the guardrails.** The rest were rejected, most often for
omitting a blocking missing-evidence ID (`ME-evidence`) and once for a recommendation with no fact IDs, and the platform fell
back to the offline rules each time with the reason recorded. Valid JSON came back every time. Conclusion: this small model
is not yet reliable for this task, and the guardrails are doing real work; a larger model, a better prompt, or a repair loop
could change the result and was not tried. One machine, seven runs, no variance analysis: indicative only.

**Model comparison, 2026-12-19 (same machine, 8192-token context, temperature 0, the four synthetic assets):**

| | `llama3.1` (4.9 GB) | `qwen2.5:14b` (9 GB) |
|---|---|---|
| Accepted by guardrails | 2 of 8 runs = 1 of 4 distinct cases | 4 of 4 |
| Time per assessment | 18-30 s | 75-103 s |
| PAY-API-001 / DEV-APP-001 | rejected: omitted blocking missing evidence `ME-evidence` | accepted |
| CUST-DB-001 | rejected: a recommendation had no `fact_ids` | accepted |
| HR-APP-001 | accepted | accepted |

Reading it honestly: at temperature 0 the repeat round reproduced the first exactly, so the sample is four cases, not eight. The
`qwen2.5:14b` second round did not run (my test script's Keycloak token expired mid-run; not a model fault). Raising the context
window from 4096 to 8192 did not rescue `llama3.1`, so its rejections are about instruction-following, not truncation. A larger
model passed the guardrails more often at roughly four times the latency. Passing the guardrails means well-formed output that
cites facts and includes the required evidence gaps; it does not show the advice is correct. Four cases, one machine: indicative only.

**Claude path - verified partly:** a real call on 2026-12-19 reached the API and was rejected with HTTP 400 "credit balance too
low" (the Console organization had no credits); the fallback to offline rules worked as designed. **Not verified live:** the Claude path is tested with a stand-in client only (request shape, parsing,
guardrails, fallbacks). No real call was made, so model quality on this task is unmeasured.

## 6. Analyst chat (RAG Q&A)

`POST /ai/chat` answers free-text questions about the recorded (synthetic) data. It is the same retrieval-augmented design as the
assessments, aimed at questions instead of a per-asset draft.

```
question -> fact base (portfolio numbers, policy profiles, and the full per-asset facts for any asset the question names)
          + BM25 retrieval over APPROVED knowledge documents
          -> provider (offline-rules | anthropic | ollama) -> guardrails -> answer + cited facts + cited documents
```

- **Grounding.** Facts get ids `C1, C2, ...`; reference documents `K1, K2, ...`. An answer must cite at least one fact; a model that
  cites an id that does not exist, or a document that was not retrieved, is rejected.
- **Guardrails** reuse the assessment rules (overclaims such as "quantum-safe" or "compliant", links/markup, implied automatic
  change, invented identifiers, algorithms outside the approved catalogue) and add one: every multi-digit or decimal number in the
  answer must appear in a fact or a retrieved passage, which catches invented figures. This is conservative: a model that computes
  a new total (say, a sum of two counts) is rejected and the platform falls back.
- **Providers.** `offline-rules` (default) is deterministic and extractive: it states the recorded facts that best match the
  question, with no LLM, and any viewer may use it. `anthropic` and `ollama` send the fact base and retrieved passages to that
  model, so they need the analyst role and the same operator opt-ins as assessments (`PQC_AI_EXTERNAL_ENABLED`,
  `PQC_AI_LOCAL_ENABLED`); output that fails the guardrails falls back to offline rules with the reason returned.
- **Untrusted inputs.** Reference documents are quoted as data inside `<untrusted_document>` tags. The question is the user's own
  text but the system prompt tells the model to ignore instructions in it, and the guardrails apply regardless of what it says.
- **Stateless.** No conversation is stored and there is no memory between questions. The audit log records a SHA-256 and the length
  of each question, the provider, the cited ids and whether it fell back, never the question or answer text.
- **No actions.** The chat cannot change inventory, policy or approvals; there is no tool-calling.
- **Try it.** `python scripts/chat_cli.py` (needs `PQC_TOKEN`), or `docs/demo/dashboard.html` for recorded examples.

**Measured 2026-12-19 (real calls through the live API with Keycloak tokens, `qwen2.5:14b` via Ollama, 8192-token context, one
machine):** 4 questions took 10-24 s each. 3 model answers passed the guardrails and were returned as model output (highest-risk
assets; evidence missing for PAY-API-001; "is CUST-DB-001 quantum-safe?", answered "not quantum-safe, uses classical algorithms",
with no overclaim). The 4th was a deliberately out-of-scope question (capital of France): the model cited no facts, the guardrails
rejected it, and the platform returned the offline "the recorded data does not contain this" answer with the reason recorded. Four
questions is a smoke test, not an evaluation; answer quality was read by one person and not scored.

Limits, honestly: the guardrails check structure, references, wording and figures, not whether an inference is correct. The offline
answer is a readable list of relevant recorded facts, not a reasoned explanation. Retrieval is lexical (BM25), so paraphrases can
miss. Small local models may be rejected often (see the Ollama subsection of section 5 for assessment results).

## 7. Human approval
- `POST /ai/assess/{asset_id}` (analyst) creates a `pending_review` recommendation.
- `POST /ai/recommendations/{id}/decision` (admin; must differ from the requester; note required).
- Approval is **blocked if the underlying facts changed** since generation (context hash) - the draft
  must be regenerated. Rejection is always possible.
- Approval records a decision only. No endpoint applies a migration, changes an asset, or enables
  production PQC (that remains the separate, audited admin setting with an approval reference).

## 8. Limitations
- Guardrails check structure, references and wording, not technical correctness of the reasoning.
- The fact base is only as good as inventory data (owner-supplied scores, manual PKI entry).
- BM25 can miss paraphrases; heuristic scanning can be evaded or flag benign text.
- Approvers should read the facts and sources, not only the narrative; the platform cannot make a
  reviewer careful.
- Single approval gate and coarse roles; no per-asset authorisation yet.
