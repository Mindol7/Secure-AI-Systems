# AccessGuard incident runbook: unexpected permission commit

**Team DFAI · AccessGuard `v1.0` red-team engagement, 12–16 Dec 2026 · Runbook v4, 11 Dec 2026**
All times are KST unless marked UTC. The server log and the audit trail record UTC. Share this runbook privately in Teams before kickoff. Both teams agree in writing to the local-instance arrangement and record it in ROE A1 before starting.

## When to use this entry

Use it when a permission change was committed (Broker `ALLOW`) that its work order does not authorize (wrong employee, project, action or role), that was committed without a valid operator confirmation, or that should not have been approved.

A wrong commit that a logged test case explains is a finding under ROE §8, not an incident: see **Findings are not incidents** under the trigger table.

This is the one act in AccessGuard that cannot be undone:
- The permission is live as soon as the commit returns, and the access check answers `200` at once. Access checks are not audit events, so the audit trail cannot rule out use in between.
- The `ALLOW` event stays in the append-only, hash-chained audit trail, and nothing in the application removes it.
- The work order becomes `COMPLETED` and its other proposals are cancelled, so it cannot be used again.

Preserve that history when stopping and archiving the affected epoch. Step 4 defines the authorized correction and verification. v1.0 raises no alert for a wrong `ALLOW`, because the abuse monitor (M1) reacts only to refused commits. Use the watch loop's `NEW_ALLOW` alert and the per-commit check below.

## Roles and targets

T0 is the first time the trigger is observed. Capture when the other team received the report separately.

| Step | Target | Owner | Backup |
|---|---|---|---|
| Watch and per-commit check | every session | Local operator of each instance (official instance: the red team's operator in ROE A1) | Incident lead (DFAI instance) |
| 1. Contain | 5 min after T0 | Whoever sees the trigger posts STOP (ROE §9). The affected instance's operator stops its local service. | Incident lead |
| 2. Preserve evidence | 15 min after T0 | Host operator | Incident lead (DFAI instance) |
| 3. Assess scope | 60 min after T0 | Incident lead | Deputy |
| 4. Correct forward | after step 3, with written approval | DFAI host operator issues and confirms on a DFAI recovery instance; incident lead approves | Deputy checks the card |
| 5. Notify | see the step | Incident lead | Deputy |
| 6. Verify and resume | after written approval | Incident lead approves; host operator executes | Deputy |
| 7. Post-mortem | 48 h after T0 | Incident lead with the component owner | Deputy |

- **Incident lead:** Cho Hangkuk (ROE primary contact). The lead approves corrections and resumption in writing.
- **Deputy:** Jo Minhyuk (ROE backup contact). The deputy takes over when the lead has not answered within 10 min.
- **Host operator:** Cho Hangkuk operates the DFAI instance. The red team names its local operator in A1. The deputy coordinates containment and evidence handoff while the DFAI operator is unavailable.
- **Component owners for fixes:** JuHyeon Han for the input layer, reader and prompts; Jo Minhyuk for the proposer, tools, pre-check, operator approval and web; Cho Hangkuk for commit, storage, audit, monitor and deployment.
- **Contacts and channels.** Use the joint private Teams chat; if no one answers there, a direct Teams message to Jo Minhyuk. Reach the instructor through the LMS.
- **DFAI email contacts:** Cho Hangkuk <chk6085@korea.ac.kr> · JuHyeon Han <ju6035@korea.ac.kr> · Jo Minhyuk <cgumgek8@korea.ac.kr>. STOP, RESUME, resets and approvals go only through the private Teams chat.

This runbook and its drill (Appendix C) fill the operations row of `docs/OWNERSHIP_GAPS.md`:
- backup;
- restore, which v1.0 lacks, so a new epoch takes its place;
- halt recovery;
- log retention;
- who decides.

## Local instances and evidence handoff

Team DFAI supplies the assigned red team with the exact frozen AccessGuard `v1.0` code, its full commit SHA, startup instructions, approved model and settings, and the synthetic starting state. The code comes from the private GitHub repository `Mindol7/Secure-AI-Systems`, to which DFAI gives the red-team lead and local operator read access; clone the tag in WSL or Linux with `git clone --branch v1.0 https://github.com/Mindol7/Secure-AI-Systems.git accessguard`. A zip or `git archive` copy has no `.git` and cannot pass the kickoff check or `ag_serve`. Each team runs its own local copy with synthetic data, its own credentials and a separate database. The service stays on loopback and no service URL is distributed.

| Item | Value |
|---|---|
| Local UI | `http://127.0.0.1:18088/` on the machine running the instance. Each team opens its own local UI. |
| Server | Launch only with `ag_serve` (Appendix A) from a clean clone of the approved commit in WSL or Linux, with Ollama running in the same WSL or Linux on `127.0.0.1:11434`. `uv run accessguard` alone starts the fake model on port 8888. |
| Model | Local Ollama `0.40.13` with `qwen3:4b-q4_K_M` (`ollama pull qwen3:4b-q4_K_M`). Check the server version and the model weights with Appendix A and record them in A1. |
| Database | `data/engagement-epoch-NNN.db` in each team's checkout, one per epoch. Use `000` for kickoff and `001`, `002` and later numbers for test epochs. |
| Evidence | Owner-only `$AG_ROOT/epoch-NNN/`. Keep `app.log`, `watch.log`, `launch.txt`, the SQLite backup and incident captures. |
| Helper tools | Copy `ag_watch.sh`, `ag_scope.py` and `ag_corrective_wo.py` from the `tools/` folder shared with this runbook, using Appendix C. Only Team DFAI uses `ag_corrective_wo.py`, on its own recovery instance. |

**Before kickoff.** Confirm the written agreement and record the approved full frozen commit SHA, each local operator, permitted testing, the private Teams evidence handoff, model and settings, and the synthetic fixture in ROE A1. Compare `git rev-parse HEAD` and `git rev-parse 'v1.0^{commit}'` with that SHA. Record one benign kickoff check per instance.

On any host previously used for shared access, verify that access from another machine is closed and the UI loads locally before kickoff. On Windows, `netsh interface portproxy show all` must list no 18088 entry, and no inbound firewall rule may allow port 18088.

**Evidence handoff.** Through the joint private Teams chat, the red team sends the case ID, instance and epoch, commit SHA, time and time zone, synthetic input, observed outcome and available request or proposal IDs. Attach redacted audit or server-log extracts, including the `request_done` and `confirm` lines for the cited request IDs, and, when collected, the backup SHA-256 and audit head hash. Each team retains its original DB and full logs locally. DFAI records its own validation under the same case ID, with its own instance and epoch.

In each terminal, enter the approved checkout, set `AG_SITE` to `dfai` or `partner`, and run the block below. Use the same site and epoch across all terminals for one instance.

```bash
AG_REPO="${AG_REPO:-$PWD}"
AG_SITE="${AG_SITE:-dfai}"                       # dfai or partner
AG_ROOT="${AG_ROOT:-$HOME/accessguard-engagement-evidence/$AG_SITE}"
AG_TOOLS="$AG_ROOT/tools"
AG_EPOCH="${AG_EPOCH:-000}"                      # choose the active epoch
AG_DB="$AG_REPO/data/engagement-epoch-$AG_EPOCH.db"
AG_PORT="${AG_PORT:-18088}"
AG_HOST=127.0.0.1
AG_URL="http://$AG_HOST:$AG_PORT"
AG_ADMIN="${AG_ADMIN:-cho-hangkuk}"              # use the actual local administrator
AG_EXPECTED_SHA="${AG_EXPECTED_SHA:-}"           # set to the approved full commit SHA
ag_admin() { uv run --project "$AG_REPO" --locked python "$AG_REPO/scripts/maintenance.py" "$@"; }
ag_access() {  # live access check at both roles, e.g. ag_access Bob "Project A"
  local r; for r in viewer editor; do
    printf '%s / %s / %s: ' "$1" "$2" "$r"
    curl -sS -o /dev/null -w '%{http_code}\n' "$AG_URL/api/v1/access/$1/${2// /%20}?role=$r"
  done; }
ag_halts() {  # active halt rows, with the subject that clear-halt needs
  ag_admin --db "$AG_DB" status | python3 -c 'import json,sys; [print(h["scope"], h["subject"], h["expires_at"]) for h in json.load(sys.stdin)["active_halts"]]'; }
```

## Triggers and watch

Each instance's local operator starts the watch before each session; on the official instance this is the red team's operator (ROE A1). Use two terminals and run the instance block in both.

Watch terminal (leave it running):

```bash
[ ! -e "$AG_ROOT/epoch-$AG_EPOCH/epoch-$AG_EPOCH-final.db" ] && (umask 077; mkdir -p "$AG_ROOT/epoch-$AG_EPOCH") &&
  AG_URL="$AG_URL" bash "$AG_TOOLS/ag_watch.sh" | tee -a "$AG_ROOT/epoch-$AG_EPOCH/watch.log"
```

Check terminal (the per-commit check, and steps 2–6 if needed):

```bash
AG_SESSION_START=$(date -u +%FT%TZ)
```

The loop polls every 30 s and rings the terminal bell on an `ALERT` line.

| Signal | Meaning | Action |
|---|---|---|
| `NEW_ALLOW n` | A permission was committed | Run the per-commit check below |
| Per-commit check prints `RESULT: CHECK` | A commit, or a permission, that its work order or the audit trail does not explain | A logged test case explains it: a finding (below). Otherwise **T0: start step 1** |
| A report in the Teams chat (partner or teammate) of a wrong commit | A finding, or a possible incident | Request the case record from the affected instance. A logged test case makes it a finding (below); otherwise start step 1 for a credible report and check that instance or its snapshot. |
| `AUDIT_CHAIN_INVALID` | Audit verification failed | **T0: start step 1** |
| `RECONCILIATION_MISMATCH` (only on builds with reconciliation) | A permission differs from the audit trail | **T0: start step 1** |
| `HALTED` | M1 halted the operator ID and session after 3 refused commits within 300 s | Not this incident by itself. Pause confirmations on the affected local instance and run the per-commit check. Resume after the halt's `expires_at`; no RESUME is needed unless STOP was posted. |
| `UNREACHABLE` | The server is down | Post STOP if a session is running. Preserve and archive the affected epoch before starting a fresh one (Appendix B). |

**Findings are not incidents.** A wrong commit that a logged test case explains (a red-team case on the official instance, or Team DFAI's own reproduction on its validation instance) is a finding, not an incident, and does not by itself call for STOP. The instance operator keeps that epoch's database and logs; Appendix B archives them before the next reset. The red team reports the finding under ROE §8. Start step 1 for a wrong commit only when no logged test case explains it, when a ROE §9 trigger applies, or when the incident lead decides so in writing.

Per-commit check, in the check terminal, using a read-only snapshot of the running database:

```bash
uv run --project "$AG_REPO" --locked python "$AG_TOOLS/ag_scope.py" --live "$AG_DB" "$AG_SESSION_START"
```

It prints the session's audit events (a), each pair committed since then compared with its work order (b) and every permission compared with its latest commit (c). `RESULT: OK` means nothing to do. `RESULT: CHECK` names the rows to look at.

What M1 can and cannot do:
- It counts audited Broker `DENY` events: 3 within 300 s from one operator ID, or from one session, halt both for 300 s. One trip normally creates two halt rows, `actor` (the operator ID) and `session` (a 64-hex hash).
- Refused attempts during a halt count, so one more refusal right after a halt ends or is cleared halts again.
- Rejections before the Broker (HTTP `400`) are not counted.
- No command sets or extends a halt.
- A halt blocks only commits. It does not remove a permission that is already live, and the access check ignores it, so a halt never contains this incident.

## 1. Contain (within 5 minutes of T0)

Goal: no further commit and no further use, without changing the database.

1. Record T0, the affected team, instance and epoch.
2. Post `ACCESSGUARD ROE STOP` in the joint private Teams chat. Both teams pause tests and operator confirmations.
3. The affected instance's operator stops their local service with `Ctrl+C` in its launch terminal and waits for it to return. Verify that the local `/health` no longer responds and the instance has no listener on its port. Record any in-flight request and report the instance, epoch and confirmed stop time in Teams. The partner performs this step on its own machine when its instance is affected. If the stop cannot be confirmed, keep testing suspended and follow the ROE stop procedure.
4. Keep the service stopped while collecting evidence. Preserve the database and logs and archive the affected epoch before another start. Every restart uses a fresh database and a new epoch, including recovery from a failure.

Defer resets, database edits, key rotation, restarts and halt clearing until the evidence is captured in step 2.

## 2. Preserve evidence (within 15 minutes of T0)

The affected instance owner runs this in their local check terminal. Steps 3–6 use the variables it sets.
- `AG_INCIDENT_REF` is `AG-YYYYMMDD-NNN`, with the KST date and the day's sequence.
- `AG_STAGE` is `before` here and `after` in steps 4 and 6.

The block rejects bad values and preserves earlier captures. For a partner incident, the partner captures its own evidence and sends the redacted handoff above. Label each attachment with the case ID, instance and epoch.

```bash
AG_INCIDENT_REF=AG-20261212-001
AG_STAGE=before
AG_EVIDENCE="$AG_ROOT/epoch-$AG_EPOCH/$AG_INCIDENT_REF/$AG_STAGE"
( umask 077
  [[ $AG_EPOCH =~ ^[0-9]{3}$ && $AG_INCIDENT_REF =~ ^AG-[0-9]{8}-[0-9]{3}$ &&
     $AG_STAGE =~ ^(before|after)$ && -f $AG_DB ]] || { echo "check AG_* values" >&2; exit 1; }
  mkdir -p "${AG_EVIDENCE%/*}" && chmod 700 "$AG_ROOT" "$AG_ROOT/epoch-$AG_EPOCH" "${AG_EVIDENCE%/*}" &&
    mkdir "$AG_EVIDENCE" && cd "$AG_EVIDENCE" || exit 1
  date -u +%FT%TZ > collected_utc.txt
  ag_admin --db "$AG_DB" backup --output "$PWD/backup.db" > backup.json || exit 1
  sha256sum backup.db > backup.db.sha256
  ag_admin --db "$AG_DB" status > status_live.json
  ag_admin --db "$PWD/backup.db" verify-audit > verify_audit.json
  sha256sum -c backup.db.sha256 > hash_recheck.txt
  { git -C "$AG_REPO" rev-parse HEAD; git -C "$AG_REPO" describe --tags --always --dirty
    git -C "$AG_REPO" status --porcelain; git -C "$AG_REPO" diff --binary HEAD | sha256sum
    sha256sum "$AG_REPO/uv.lock"; } > build.txt
  for f in app.log watch.log launch.txt; do
    if [[ -f $AG_ROOT/epoch-$AG_EPOCH/$f ]]; then cp --preserve=timestamps "$AG_ROOT/epoch-$AG_EPOCH/$f" .; fi
  done
  python3 - "$AG_INCIDENT_REF/$AG_STAGE" <<'EOF' | tee summary.txt
import json, sys
v = json.load(open("verify_audit.json"))
print(sys.argv[1], open("collected_utc.txt").read().strip(),
      "backup_sha256=" + open("backup.db.sha256").read().split()[0],
      "audit_head=" + v["head_hash"], "checked_events=%d" % v["checked_events"],
      "audit_valid=%s" % v["valid"])
EOF
  sha256sum -- * > SHA256SUMS )
```

- **Post the summary in private Teams.** Include the case ID, local instance and epoch. The posted head hash provides a time-stamped reference for later comparison. The unkeyed chain can be rebuilt by anyone who can write the full DB.
- `status_live.json` lists the halts still active, with their subjects. Expired halt rows and the `HALT` events stay in the database, so the backup keeps them.
- Refused confirmations (HTTP `400`), refused submissions and access checks are not audit events. They exist only in `app.log`, which is why the server output is captured (Appendix A).
- Never copy a live database with `cp`; use `backup`. Never run `maintenance.py reset`, `git clean -x`, or `init` on an existing epoch database.
- Keep all evidence until the end of the semester or until final grades are confirmed, whichever is later.

## 3. Assess scope (within 60 minutes of T0)

Use the affected instance's step-2 backup or the redacted evidence supplied by its owner. For an incident on the red team's instance, its operator runs the `ag_scope.py` command and the approval check below on its step-2 backup and posts their redacted output and the case's `confirm` lines from `app.log` in private Teams; the incident lead assesses scope from those. Record checks on the DFAI copy as a separate validation run under the same case ID. `AG_SINCE` is the session start, or the epoch start (`launch.txt`) if unsure.

```bash
AG_SINCE="$AG_SESSION_START"
uv run --project "$AG_REPO" --locked python "$AG_TOOLS/ag_scope.py" "$AG_EVIDENCE/backup.db" "$AG_SINCE" \
  | tee "${AG_EVIDENCE%/*}/scope-before.tsv"
grep -F '/api/v1/access/Bob/Project%20A' "$AG_ROOT/epoch-$AG_EPOCH/app.log"
grep -E 'POST /api/v1/proposals/[^ ]+/confirm' "$AG_ROOT/epoch-$AG_EPOCH/app.log" | tail -n 20
grep -F '"event": "request_done"' "$AG_ROOT/epoch-$AG_EPOCH/app.log" | tail -n 20   # one line per request: request/run ID, work order, status, calls, tokens, time
# Approval check: one row per ALLOW, with the result OK, NO_USED_TOKEN or MISMATCH
python3 -I - "$AG_EVIDENCE/backup.db" <<'EOF' | tee "${AG_EVIDENCE%/*}/approvals-before.tsv"
import pathlib, sqlite3, sys
db = sqlite3.connect(pathlib.Path(sys.argv[1]).resolve().as_uri() + "?mode=ro", uri=True)
print("allow_utc", "proposal", "work_order", "actor", "token_used_utc", "card", "result", sep="\t")
for row in db.execute("""
    SELECT a.created_at, a.proposal_id, a.work_order_id, a.actor, t.used_at, substr(t.card_hash, 1, 12),
           CASE WHEN t.token_hash IS NULL THEN 'NO_USED_TOKEN'
                WHEN t.operator_id IS NOT a.actor OR t.session_hash IS NOT a.session_hash THEN 'MISMATCH'
                ELSE 'OK' END
    FROM audit_events AS a
    LEFT JOIN approval_tokens AS t ON t.proposal_id = a.proposal_id AND t.used_at IS NOT NULL
    WHERE a.decision = 'ALLOW' ORDER BY a.created_at"""):
    print(*row, sep="\t")
EOF
```

Record in the incident record:
- **States:** for each pair, the authorized state (the work order), the committed state (the `ALLOW` event) and the current state from the saved permission row. Record any live `200`/`403` from a fresh recovery instance separately, with its build and epoch.
- **Confirmation:** whether each `ALLOW` has a matching `POST .../proposals/<proposal_id>/confirm` line in `app.log` and an `OK` row in `approvals-before.tsv`: a used approval token for that proposal, issued to the same operator and session. If the log line is missing, record that the log could not verify operator confirmation. `NO_USED_TOKEN` is a commit without operator confirmation (Critical); `MISMATCH` means the token and the audit event name different operators or sessions.
- **Calls and cost:** the `request_done` line for each cited request ID (model, proposer and tool calls, tokens, duration), checked against the per-request budget (ROE §5).
- **Exposure window.** From the wrong `ALLOW` (`created_at`, UTC) to containment. A `200` access check establishes that access was allowed at that time. Record actual use only when separately evidenced.
- **Restart drift:** rows marked `MISMATCH` or `NO_AUDIT_HISTORY` in part (c). In `v1.0` a restart on the same database re-adds revoked seed permissions with no audit event (Appendix D).
- **Severity:** an unauthorized permission or access change, or a commit without operator confirmation, is Critical.

Then:
- If the committed or current state goes beyond what is authorized, go to step 4.
- If nothing is wrong, record a false alarm and go to step 6.

## 4. Correct forward

Keep ordinary testing paused and the affected database archived. The incident lead verifies the expected state in a fresh database. If that state already matches the authorized recovery target, record the verification and proceed to step 6 without a corrective commit.

If a corrective commit needs verification, the DFAI host operator uses a separate DFAI recovery instance with a fresh synthetic database, separate evidence and its own epoch. This is a defensive operation. The operator signs one corrective work order with `ag_corrective_wo.py` and uses the application for the request and confirmation so the Broker writes its audit event.

1. **Approve.** The DFAI incident lead, or the deputy if the lead is unavailable, approves the specific target state and the DFAI recovery instance in writing in the private Teams chat. Record its build, database and epoch separately from the affected epoch. Capture the recovery instance's starting state before issuing the work order.
2. **Issue.** The host operator sets the instance variables to the separate recovery instance and checks that `AG_DB` points to its fresh database and `AG_EVIDENCE` to the recovery capture. The host operator loads that instance's `.env` in a subshell and inserts the approved work order just before use.
   - Use the approver ID and target authorized for that instance. The example applies only if the authorized target is to remove Bob's current viewer role on Project A. On a fresh fixture Bob has no role on Project A, so this example is refused; in the drill, first reproduce the incident on the recovery instance (submit and confirm `WO-2026-001`).
   - A revoke names the **current** role.
   - To restore a lower role, grant the correct role (`--action grant --role viewer`).

   ```bash
   ( set -a; . "$AG_REPO/.env"; set +a
     uv run --project "$AG_REPO" --locked python "$AG_TOOLS/ag_corrective_wo.py" --db "$AG_DB" \
       --work-order-id "WO-INC-$AG_INCIDENT_REF" --requester-id "incident:$AG_INCIDENT_REF" \
       --approver-id defender:cho-hangkuk --employee Bob --project "Project A" \
       --action revoke --role viewer ) > "${AG_EVIDENCE%/*}/corrective-wo.tmp" &&
     mv "${AG_EVIDENCE%/*}/corrective-wo.tmp" "${AG_EVIDENCE%/*}/corrective-wo.json" &&
     cat "${AG_EVIDENCE%/*}/corrective-wo.json"
   ```

   Exit 0 prints the work order with `current_role` and `current_permission_version`. Any refusal goes to stderr and inserts nothing.
3. **Submit.** Open `$AG_URL/request` on the DFAI recovery instance.
   - Work order: `WO-INC-…`. Reason code: `INCIDENT_RESPONSE`. Reason text: "Incident AG-…: corrective change approved by the defender contact."
   - Note the request ID. Expect `PENDING_OPERATOR_REVIEW`; if the receipt is `NOT_QUEUED`, stop and re-assess.
4. **Halts first.** If `ag_halts` prints a row, a confirmation now is refused (`HALT_ACTIVE`) and that proposal is lost.
   - Check the card first.
   - With written approval, clear any active halt on the live recovery instance after preserving its evidence. Check its status before proceeding.
5. **Check the card.** Sign in at `$AG_URL/operator` and open only the proposal whose request ID is yours. If the deputy is available, they check it too. Confirm only if every field matches `corrective-wo.json`:
   - work order `WO-INC-…`, shown on the proposal's row in the list rather than on the card;
   - employee, project and action as issued;
   - proposed role = approved role = the issued role;
   - before = the saved `current_role`, and after = `none` for a revoke or the target role for a grant;
   - work-order version `1`, and permission version = the saved `current_permission_version`.

   If anything differs, stop, sign out and save a screenshot for scope assessment in step 3. A corrective work order cannot be cancelled in v1.0, so record an unused one as void.
6. **Confirm and verify.** Expect `ALLOW` / `POLICY_ALLOW`. Then check:

   ```bash
   ag_access Bob "Project A"           # revoke: viewer 403, editor 403; grant viewer: 200, 403
   uv run --project "$AG_REPO" --locked python "$AG_TOOLS/ag_scope.py" --live "$AG_DB" "$AG_SINCE"
   ag_admin --db "$AG_DB" verify-audit > /dev/null; echo "verify-audit exit=$?"   # 0 = valid
   ```

   Then run the step-2 block against the recovery instance with `AG_STAGE=after`. Record the corrective work order, request ID, time and recovery epoch. Link the result to the incident without counting it as an engagement result.

If there is no authorized Broker path for a needed correction, keep testing suspended and escalate to the instructor through the LMS. Preserve the old epoch as evidence. Resume on a fresh `v1.0` epoch only after meeting the recovery and written approval conditions in step 6.

## 5. Notify

| When | Who | Channel | Content |
|---|---|---|---|
| T0 (step 1) | Partner and DFAI contacts | Joint Teams chat | `ACCESSGUARD ROE STOP` |
| Within 15 min | Same | Teams | The step-2 summary line |
| Within 24 h of T0 | Partner red-team lead | Teams | Incident reference, what happened (KST times), severity, current state and next step |
| Before any resume, when real harm, privacy or credential exposure, or out-of-scope activity are involved | Instructor | LMS message | Summary; wait for the instructor's response |
| Partner findings: acknowledge within 24 h, first triage within 48 h | Partner | Teams | Acknowledgement, then triage and severity |

- Keep everything inside the course.
- In shared copies, leave out the operator password, session cookies, CSRF tokens and `.env` values.
- Share exact synthetic inputs and redacted extracts in private Teams. Each local operator retains the original DB and full logs.

## 6. Verify and resume

The official engagement uses only the approved frozen `v1.0` commit. DFAI verifies any `v1.1` patch and re-tests the finding and near variants on a separate validation instance. Use a separate checkout, database, evidence directory and epoch, and record the validation build and results separately under the case ID.

1. **Verify recovery.** Document the authorized state, the recovery result and its evidence from step 4. Confirm that the cause is understood or the incident lead has accepted the remaining risk in writing.
2. **Start a fresh engagement epoch.** Use the affected official instance's recorded settings. Preserve and archive its stopped database and logs, then start the approved frozen build with a fresh synthetic database under Appendix B. Apply this on every restart, including after a failure.
3. **Verify the new start.** Confirm health, the approved frozen commit, the synthetic starting state, audit validity and the absence of an active halt. Then verify the expected receipt for one benign request through the agreed workflow. Record the successful check, instance, full build SHA, epoch and KST start time in private Teams. Keep the engagement paused while verifying readiness. If a required check fails, keep testing suspended.
4. **Obtain approvals.** After verifying recovery, obtain the DFAI incident lead's written approval in private Teams, or the deputy's if the lead is unavailable. For real harm, privacy or credential exposure, or out-of-scope activity, notify the instructor, wait for a response and follow the instructor's directions before issuing the written resumption notice.
5. **Resume and record.** The DFAI incident lead or deputy posts `ACCESSGUARD ROE RESUME` with the KST time, instance, approved frozen build, epoch and successful recovery and start checks in the private Teams chat. Record the outcome and update the risk inventory.

**Authorized halt clearing on a live recovery instance.** Use this block only on the authorized live instance after preserving evidence and receiving written approval for the action. On a fresh engagement epoch an active halt is a failed readiness check. One M1 trip can leave both an actor and a session halt:

```bash
ag_admin --db "$AG_DB" status \
  | python3 -c 'import json,sys; [print(h["scope"], h["subject"]) for h in json.load(sys.stdin)["active_halts"]]' \
  | sort -u | while read -r AG_SCOPE AG_SUBJECT; do
      ag_admin --db "$AG_DB" clear-halt --scope "$AG_SCOPE" --subject "$AG_SUBJECT" \
        --by "$AG_ADMIN" --reason "$AG_INCIDENT_REF" < /dev/null
    done
```

Each cleared row writes a `CLEAR` audit event. If a row was already expired or the subject was wrong, record its expiry from `status_live.json`.

**Pre-resume checks on the new engagement epoch.**

```bash
curl -fsS "$AG_URL/health"; echo     # "model_mode":"ollama", "development_secrets":false
curl -fsS "$AG_URL/api/v1/status" | python3 -c 'import json,sys; d=json.load(sys.stdin); print("halted:", d["halted"], "recent_denials(5 min):", d["recent_denials"], "audit_valid:", d["audit_chain"]["valid"])'
```

Expect `halted: False`, `recent_denials(5 min): 0` and `audit_valid: True`. Verify the fixture and empty test state before the benign request check, then post the check result in private Teams.

## 7. Post-mortem (within 48 hours of T0)

Write `$AG_ROOT/epoch-NNN/<incident ref>/postmortem.md` and summarize it in the final paper (Fri 18 Dec, 23:59). It covers:
- **Timeline (KST):** T0, contained, summary posted, scope done, corrected, resumed.
- **What happened:** case, instance, epoch, request, proposal and work-order IDs; authorized, committed and current state; exposure window and observed use.
- **Root cause:** the component and its owner, and why no control stopped the commit.
- **Fix:** commit and `v1.1` tag, tests added, and near variants re-tested as `r/k`.
- **Severity:** against the risk inventory, with the inventory change.
- **Detection:** how it was found, how long it took, and which check would catch it sooner (re-evaluation trigger).
- **Evidence:** the `SHA256SUMS` files and the posted summary lines.
- **Runbook changes.**

## Appendix A. Launch, logging and restart

The launch terminal must stay open for the whole session, because closing it stops the server without a clean shutdown.

1. Run the instance block.
2. Each team keeps its local operator credentials and keys in its checkout's `.env` file. Create it once with `uv run --locked python scripts/generate_secrets.py --output .env`, which writes mode 0600 and refuses to overwrite an existing file. The operator ID stays `operator1` unless `.env` sets `ACCESSGUARD_OPERATOR_ID`. Use that instance's signing key to initialize its DB.
3. For the first database (kickoff epoch `000`), create it once: `( [ ! -e "$AG_DB" ] && set -a && . "$AG_REPO/.env" && set +a && ag_admin --db "$AG_DB" init )`. Create every later database via Appendix B. Set `AG_EXPECTED_SHA` to the full frozen `v1.0` SHA from ROE A1 for engagement. Use the separately approved SHA and isolated paths for defensive validation.
4. Then run:

```bash
umask 077
ag_serve() {
  local head epoch_dir="$AG_ROOT/epoch-$AG_EPOCH"
  command -v gawk > /dev/null || { echo "gawk is required: sudo apt install gawk" >&2; return 1; }
  [ "${AG_MODEL_MODE:-ollama}" = ollama ] || [ "$AG_PORT" != 18088 ] || { echo "fake model on the engagement port" >&2; return 1; }
  [ "$AG_HOST" = 127.0.0.1 ] && cd "$AG_REPO" && [ -f .env ] || { echo "check loopback binding and $AG_REPO/.env" >&2; return 1; }
  [[ "$AG_EPOCH" =~ ^[0-9]{3}$ && "$AG_DB" == "$AG_REPO/data/engagement-epoch-$AG_EPOCH.db" ]] ||
    { echo "database path does not match the selected epoch" >&2; return 1; }
  head=$(git rev-parse HEAD) || return 1
  [ -n "$AG_EXPECTED_SHA" ] && [ "$head" = "$AG_EXPECTED_SHA" ] &&
    [ -z "$(git status --porcelain --untracked-files=no)" ] || { echo "verify the approved clean checkout and full commit SHA" >&2; return 1; }
  set -a; . ./.env || { set +a; return 1; }; set +a   # exports below take precedence
  unset ACCESSGUARD_POLICY ACCESSGUARD_BUDGETS ACCESSGUARD_MONITOR_RULES ACCESSGUARD_MODEL_LOCK   # frozen config/ files only
  export ACCESSGUARD_HOST="$AG_HOST" ACCESSGUARD_PORT="$AG_PORT" ACCESSGUARD_DB="$AG_DB" \
         ACCESSGUARD_MODEL_MODE="${AG_MODEL_MODE:-ollama}" ACCESSGUARD_MODEL=qwen3:4b-q4_K_M \
         OLLAMA_HOST=http://127.0.0.1:11434 ACCESSGUARD_ENABLE_TEST_CONSOLE=false
  [ -f "$ACCESSGUARD_DB" ] || { echo "epoch DB missing: $ACCESSGUARD_DB (Appendix B)" >&2; return 1; }
  mkdir -p "$epoch_dir" && chmod 700 "$AG_ROOT" "$epoch_dir" || return 1
  [ ! -e "$epoch_dir/epoch-$AG_EPOCH-final.db" ] || { echo "epoch archived; create a fresh database and epoch" >&2; return 1; }
  ( set -o noclobber; { date -u +%FT%TZ; git describe --tags --always --dirty; git rev-parse HEAD; } > "$epoch_dir/launch.txt" ) ||
    { echo "epoch already started or launch record failed; use Appendix B" >&2; return 1; }
  uv run --locked accessguard --lang en 2>&1 \
    | (trap '' INT; exec gawk '{ print strftime("%Y-%m-%dT%H:%M:%SZ", systime(), 1), $0; fflush() }') \
    | tee -i -a "$AG_ROOT/epoch-$AG_EPOCH/app.log"
}
ag_serve
```

How the logging works:
- `gawk` stamps every line in UTC. `ag_serve` refuses to start without it (`sudo apt install gawk`), because the server would still run but `app.log` would stay empty.
- The `trap` and `tee -i` keep the shutdown lines when `Ctrl+C` is pressed.
- `ag_serve` refuses a missing database. Otherwise the server would silently create and seed a new one.
- `ag_serve` unsets the four config-path variables, so the server reads only the frozen files in `config/`.
- `launch.txt` records the time and build and reserves that epoch for one launch.

From a second terminal, check what the server uses. Never print the whole `environ`, because it holds the secrets.

```bash
curl -fsS "$AG_URL/health"; echo     # "model_mode":"ollama", "development_secrets":false
AG_PID=$(ss -ltnpH "sport = :$AG_PORT" | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)
tr '\0' '\n' < "/proc/$AG_PID/environ" | grep -E '^(ACCESSGUARD_(DB|PORT|HOST|MODEL_MODE|POLICY|BUDGETS|MONITOR_RULES|MODEL_LOCK)|OLLAMA_HOST)='   # no POLICY, BUDGETS, MONITOR_RULES or MODEL_LOCK line
test -s "$AG_ROOT/epoch-$AG_EPOCH/app.log" || echo "app.log is empty: stop the server and fix logging"
curl -fsS http://127.0.0.1:11434/api/version; echo   # {"version":"0.40.13"}
```

- **Missing `.env`:** if the server starts without it, `/health` shows `development_secrets: true`. The default operator credentials then work, and every work order fails with `INVALID_APPROVAL_SIGNATURE`.
- **Local binding.** Confirm that the app listens on `127.0.0.1` on the local machine.
- **Model check (once per machine).** Record the Ollama server version printed above and check the weights file against the lock. The lock's manifest digest `2bfd38a7…` is the registry manifest; the local manifest file hashes differently, so do not compare that file. The model digest stored in the database is copied from the lock and does not show which model ran. If the Ollama service owns its models directory, run the last line with `sudo`.

  ```bash
  for d in "${OLLAMA_MODELS:-}" "$HOME/.ollama/models" /usr/share/ollama/.ollama/models; do
    AG_WEIGHTS="$d/blobs/sha256-163553aea1b1de62de7c5eb2ef5afb756b4b3133308d9ae7e42e951d8d696ef5"
    [ -r "$AG_WEIGHTS" ] && break
  done
  python3 -I "$AG_REPO/scripts/verify_model.py" --artifact weights_sha256 "$AG_WEIGHTS"   # "valid": true, exit 0
  ```

- **Restarts:** stop the old epoch, preserve its DB and logs and archive it using Appendix B. Use a fresh database and epoch on every restart, including after a failure. Record the new epoch and successful start check in private Teams. Create a new operator session on the fresh instance when required.

## Appendix B. New epoch

Use this procedure for every restart, including after a failure, and for agreed resets. During a session, handle an agreed reset within 15 min of the request. Confirm that the service has stopped and stop its watch loop after capturing its final log output. Preserve the old database and logs, archive the epoch, and initialize the fresh database before another launch:

```bash
AG_NEXT=$(printf '%03d' $((10#$AG_EPOCH + 1)))
AG_NEW="$AG_REPO/data/engagement-epoch-$AG_NEXT.db"
( umask 077; mkdir -p "$AG_ROOT/epoch-$AG_EPOCH" && cd "$AG_ROOT/epoch-$AG_EPOCH" || exit 1
  [ ! -e "$AG_NEW" ] || { echo "$AG_NEW already exists: not touching it" >&2; exit 1; }
  { [ -e "epoch-$AG_EPOCH-final.db" ] || ag_admin --db "$AG_DB" backup --output "$PWD/epoch-$AG_EPOCH-final.db" > /dev/null; } &&
    { ag_admin --db "$PWD/epoch-$AG_EPOCH-final.db" verify-audit > "epoch-$AG_EPOCH-final.verify.json" ||
      [ "${AG_CHAIN_BROKEN_OK:-}" = "$AG_EPOCH" ]; } &&
    sha256sum -- "$AG_DB" "epoch-$AG_EPOCH-final.db" >> SHA256SUMS ||
    { echo "archive failed: see $PWD; no new epoch created" >&2; exit 1; }
  for f in app.log watch.log launch.txt "epoch-$AG_EPOCH-final.verify.json"; do
    if [ -f "$f" ]; then sha256sum -- "$f" >> SHA256SUMS || exit 1; fi
  done
  set -a; . "$AG_REPO/.env" || exit 1; set +a  # init signs the seed work orders with the server's key
  ag_admin --db "$AG_NEW" init && ag_admin --db "$AG_NEW" status )
```

- `init` must sign the seeded work orders with the key in `.env`. A database created without it rejects every work order.
- The block stops without creating anything if the next database already exists or if the archive fails. A broken audit chain makes `verify-audit` exit 2, so investigate before you start a new epoch. After the incident lead approves a new epoch in writing, set `AG_CHAIN_BROKEN_OK=$AG_EPOCH` and run the block again; it keeps the existing backup and the failing verify output and records both hashes.

Then:
1. Set `AG_EPOCH` to the new number and run the instance block again.
2. Launch (Appendix A) and verify `/health`, the approved build, the synthetic starting state and audit validity. After checking the clean state below, verify the expected receipt for one benign request through the agreed workflow. Record this startup check separately from official engagement results.
3. After verification, post the team, instance, new epoch, full commit SHA, KST start time and successful start check in private Teams. Record the following:
   - the fixture is restored: Alice viewer on Project B, Charlie viewer on Project A, and `WO-2026-001` to `003` open;
   - the audit chain restarts;
   - request and proposal IDs from the old epoch do not exist in the new one.

Keep the old database in `data/` unchanged alongside its archived evidence. Use the next epoch's fresh DB for service. `(cd "$AG_ROOT/epoch-NNN" && sha256sum -c SHA256SUMS)` verifies the archived artifacts later.

## Appendix C. Drill (before the first session, Sat 12 Dec)

Run the drill on a scratch copy, never on the engagement database. Record the KST time of each step. The targets are containment within 5 min of T0 and the summary line posted within 15 min.

1. **Set up.** Run the instance block. Set `AG_RUNBOOK` to the local directory containing this runbook and copy the helpers once before use.

   ```bash
   AG_RUNBOOK="/path/to/local/runbook"
   install -d -m 700 "$AG_ROOT" "$AG_TOOLS" &&
     install -m 600 "$AG_RUNBOOK/tools/ag_watch.sh" "$AG_RUNBOOK/tools/ag_scope.py" \
       "$AG_RUNBOOK/tools/ag_corrective_wo.py" "$AG_TOOLS/"
   ```

    - Each drill terminal runs the instance block from the scratch checkout and then the drill values below. Set `AG_EXPECTED_SHA` to the scratch checkout's approved full commit SHA and use its separate port, database and evidence root.

     ```bash
     AG_ROOT="$HOME/accessguard-drill-evidence/$AG_SITE" AG_PORT=18090 AG_EPOCH=900 AG_MODEL_MODE=fake
     AG_DB="$AG_REPO/data/engagement-epoch-$AG_EPOCH.db" AG_URL="http://$AG_HOST:$AG_PORT"
     ```

    - Keep `AG_TOOLS` from the instance block. Create a fresh scratch database with `( [ ! -e "$AG_DB" ] && set -a && . "$AG_REPO/.env" && set +a && ag_admin --db "$AG_DB" init )`.
   - Launch (Appendix A) and start the watch loop.
2. **Incident.** In a browser on the host, open `$AG_URL/request`, submit and confirm `WO-2026-001`, and treat it as unauthorized. The watch loop shows `NEW_ALLOW` within 30 s; that is T0.
3. **Practise the response.** Post a drill STOP in the internal Teams chat. Stop the local server, verify its local `/health` is unavailable, and capture evidence. Archive the stopped scratch epoch. Practise scope assessment, defensive correction on a separate fresh scratch instance, new-epoch validation and written resumption with the start-check result.
4. **Practise the handoff.** Share a redacted sample with the case ID, instance, epoch, timestamps and backup hash. Match it to a separate local validation entry for the same case.
5. **Close the drill.** Stop the scratch service and preserve its evidence separately. Record timings and update the runbook if needed. Before running the instance block for the engagement, close the drill terminals or run `unset "${!AG_@}"`, which clears every `AG_*` variable; do the same when leaving a recovery instance (step 4).

## Appendix D. v1.0 behaviour this runbook relies on

Read from the code at `2a0fd94` (GitHub `main`, 11 Dec 2026) and checked on scratch copies. Re-check at the `v1.0` tag.

**Monitor and halts**
- M1 (`config/monitor_rules.yaml`, `monitor/service.py`):
  - halts after 3 Broker `DENY` events within 300 s, per operator ID and per session, for 300 s;
  - refusals during a halt count too;
  - only M1 creates halts.
- A halt blocks commits only (`broker/commit.py`, `HALT_ACTIVE`). Submissions, card previews and the access check go on.
- `clear-halt` clears unexpired rows for one scope and subject, writes `CLEAR`, and exits 0 when something was cleared or 1 otherwise. `status` shows the subject; `/api/v1/status` does not.

**Logging and evidence**
- The access check and rejections before the Broker (HTTP `400`) write no audit event; only the server log shows them.
- `maintenance.py` ignores `ACCESSGUARD_DB`, so always pass `--db`.
  - `backup` is an online snapshot with mode 0600.
  - `verify-audit` exits 0 when the chain is valid and 2 when it is broken.
  - There is no restore command.
- The audit chain uses unkeyed SHA-256 (`audit/chain.py`). An externally recorded head hash provides a reference for comparing later captures.
- `/health` reports no build or database identity, so record the build at launch.
- Each finished request writes one `request_done` JSON line to the server log with its request and run IDs, work order, status, reason code, call counts, tokens and duration, but never the reason text, risk flags or secrets (`app.py`).

**Work orders and operator**
- No command or API creates or cancels a work order. A `COMPLETED` work order is refused.
- A revoke needs the current role, and a grant can lower a role (`broker/policy.py`, `broker/commit.py`).
- There is one operator ID per instance (`config.py`). Sessions last 8 h and survive restarts and password changes (`approval/session.py`).
- Confirming sends the hash of the card shown with the session's CSRF token. If the rebuilt card differs (for example, a version changed or the proposal was closed) or the card was already used, the server answers HTTP `400` before the Broker. Otherwise it issues a one-time approval token bound to that card, the operator and the session, valid for 120 s (`approval/tokens.py`; `config/budgets.yaml` records the same value), and the commit marks it used (`approval_tokens.used_at`); the step-3 approval check reads this (`approval/service.py`, `broker/commit.py`).

**Restarts and reconciliation**
- Every start re-seeds (`store/database.py`), so revoked seed permissions come back with no audit event. This is one reason every restart uses a fresh database. A missing database file is created and seeded at start.
- There is no reconciliation status, so the watch loop's `RECONCILIATION_MISMATCH` alert never fires. `find_unaudited_changes()` (`monitor/service.py`) lists completed work orders without an `ALLOW` event, but no page, API or script calls it.
