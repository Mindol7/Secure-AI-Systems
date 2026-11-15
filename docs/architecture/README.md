# AccessGuard architecture

The implementation follows the architecture in `assets/AccessGuard_architecture.png`.
Its core invariant is: **model output carries no authority**.

## Data and authority flow

1. The server reloads the approved work order, verifies approval provenance,
   checks separation of duty, and normalizes `reason_text` with NFKC.  It also
   checks that `change_reason_code` is one of the closed codes and does not
   contradict the work order's action (`PROJECT_COMPLETED` is revoke-only).
2. A quarantined reader sees only the data-marked reason and returns exactly
   four Boolean risk flags.  It has no tools.
3. The proposer sees the verified goal, flags, budgets, and provenance-tagged
   observations.  It never sees the raw reason or any secret.
4. The agent can call only `lookup_employee`, `get_current_role`, and
   `submit_proposal`.  There is deliberately no database-write tool.
5. `submit_proposal` invokes a read-only Broker pre-check.  The pure policy
   requires employee, project, action, and role to exactly match the work order.
6. A logged-in operator confirms a fixed-field card.  The server creates a
   proposal/card/version/session-bound token valid for at most 120 seconds.
7. Commit starts `BEGIN IMMEDIATE`, validates the unused token, reloads all
   current state, runs the same policy again, and writes permission, token-use,
   work-order state, and audit event in one transaction.
8. Audit events form a SHA-256 hash chain.  Three denials in five minutes set a
   scoped halt switch.  Access checks read the current permission table and
   return an HTTP-domain 200 or 403 decision.

## Trust boundaries

- **TB1 — request boundary:** trusted work-order fields and untrusted
  `reason_text` are stored, validated, and prompted separately.  The requester
  also picks `change_reason_code` from a closed list.  It is an unverified
  claim: it is stored, shown to the operator labelled as the requester's claim,
  and copied into commit audit metadata.  It is never prompted, and no
  deterministic check uses it except one refusal (`PROJECT_COMPLETED` is
  revoke-only).
- **TB2 — authority boundary:** everything above it is a proposal or
  observation.  Only operator approval plus deterministic Broker code below it
  can mutate authoritative state.

## Required negative properties

- The `input` and `agent` packages cannot import Broker, store, audit,
  approval, or web packages.
- The authority and web packages cannot import the agent package.
- The model process receives no database path, signing/HMAC key, session
  secret, approval token, or commit callback.
- Pydantic validates structure and types; it never authorizes a role change.

`lint-imports` checks package direction, while boundary and seam tests check
that the assembled service preserves these properties.
