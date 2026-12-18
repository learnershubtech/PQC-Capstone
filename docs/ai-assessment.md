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

Enabling Claude is an operator decision: set `PQC_AI_EXTERNAL_ENABLED=true`, provide credentials
(`ant auth login`, or `ANTHROPIC_API_KEY`) and optionally `PQC_AI_MODEL` (default `claude-opus-5-5`).
Review data classification first: facts include application names, owners and configuration. Each
external call is audited with a SHA-256 and size of what was sent. The Claude request enables the
API's server-side refusal fallback (`fallbacks: "default"`); a refusal or any error falls back to
the offline rules. Usage is billed to the Anthropic account used.

**Not verified live:** the Claude path is tested with a stand-in client only (request shape, parsing,
guardrails, fallbacks). No real call was made, so model quality on this task is unmeasured.

## 6. Human approval
- `POST /ai/assess/{asset_id}` (analyst) creates a `pending_review` recommendation.
- `POST /ai/recommendations/{id}/decision` (admin; must differ from the requester; note required).
- Approval is **blocked if the underlying facts changed** since generation (context hash) - the draft
  must be regenerated. Rejection is always possible.
- Approval records a decision only. No endpoint applies a migration, changes an asset, or enables
  production PQC (that remains the separate, audited admin setting with an approval reference).

## 7. Limitations
- Guardrails check structure, references and wording, not technical correctness of the reasoning.
- The fact base is only as good as inventory data (owner-supplied scores, manual PKI entry).
- BM25 can miss paraphrases; heuristic scanning can be evaded or flag benign text.
- Approvers should read the facts and sources, not only the narrative; the platform cannot make a
  reviewer careful.
- Single approval gate and coarse roles; no per-asset authorisation yet.
