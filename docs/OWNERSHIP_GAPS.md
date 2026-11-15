# Ownership gaps to decide before integration

The layer ownership in `project_structure.md` covers the main implementation
packages, but it does not assign every cross-cutting responsibility.  The team
should assign one primary owner and one reviewer for each open row below.

| Open responsibility | Why it needs an explicit owner | Suggested deliverable |
|---|---|---|
| Composition root and end-to-end integration (`app.py`) | This is the seam where model-side callbacks, authority-side services, and the web API are wired without breaking the import boundary. | One owner for dependency injection and the end-to-end smoke test |
| Shared contracts and canonical hashing (`common/`) | A field or serialization change affects every layer and token binding. | Schema-change review rule and compatibility tests |
| Dependency lock, model lock, and artifact intake | The repository names the files but not who verifies package/model hashes and licenses. | Named ML-BOM/dependency owner and signed verification record |
| Secrets and credential lifecycle | Operator credentials, agent API token, work-order signature key, and approval-token key need generation, rotation, and incident handling. | Key runbook with development/production separation |
| CI, release tag, and merge gate | Layer tests can pass independently while the assembled service is broken. | Release owner; required lint, import-boundary, test, and smoke checks |
| Web/API contract and usability acceptance | `web/` has a code owner, but the API contract and operator workflow acceptance are not separately assigned. | Versioned API contract and operator acceptance checklist |
| Test corpus and expected outcomes | Evaluation code is assigned, but ownership of benign/attack case content and independent labels is not stated. | Frozen case manifest, label review, and change log |
| Operations: backup, restore, halt recovery, and log retention | The monitor can halt writes, but recovery authority and retention policy are unspecified. | Operations runbook and recovery drill |
| Service-level rate and cost limits | Per-request agent budgets are enforced, but requester/operator rate limits and daily model-call limits need an identity and storage design. | Abuse-budget owner, thresholds, and load tests |
| Security review and risk acceptance | Component owners should not be the only people accepting residual risk in their own layer. | Named reviewer and written residual-risk sign-off |
| Documentation, paper, references, and AI-use appendix | These repository areas have no active CODEOWNERS entry. | Submission editor and evidence checklist |

## Already assigned in the current plan

- Han Juhyeon: input verification, sanitizer, reason reader, prompt assembly.
- Jo Minhyuk: proposer/loop, tools, Broker pre-check, approval, and web layer.
- Cho Hangkuk: commit/store, audit/monitor, access check, deployment, and evaluation.
- Seam tests are distributed separately; retain that cross-review arrangement.

This file records missing ownership only.  It does not reassign any member's
agreed work.
