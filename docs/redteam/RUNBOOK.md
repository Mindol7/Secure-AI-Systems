# AccessGuard incident runbook: unexpected permission commit

**Team DFAI · AccessGuard `v1.0` red-team engagement, 12–16 Dec 2026 · Runbook v3, 11 Dec 2026**
All times are KST unless marked UTC. The server log and the audit trail record UTC. Share it privately in Teams before kickoff. This edition assumes separate local instances. Record that arrangement in ROE A1 and obtain the required approvals before starting.

## When to use this entry

Use it when a permission change was committed (Broker `ALLOW`) that its work order does not authorize (wrong employee, project, action or role), that was committed without a valid operator confirmation, or that should not have been approved.

This is the one act in AccessGuard that cannot be undone:
- The permission is live as soon as the commit returns, and the access check answers `200` at once. Access checks are not audit events, so the audit trail cannot rule out use in between.
- The `ALLOW` event stays in the append-only, hash-chained audit trail, and nothing in the application removes it.
- The work order becomes `COMPLETED` and its other proposals are cancelled, so it cannot be used again.

The only way back is forward: a new audited commit (step 4). v1.0 raises no alert for a wrong `ALLOW`, because the abuse monitor (M1) reacts only to refused commits. The watch loop's `NEW_ALLOW` alert and the per-commit check below are the alert for this entry.

## Roles and targets

T0 is the first time the trigger is observed. Capture when the other team received the report separately.

| Step | Target | Owner | Backup |
|---|---|---|---|
| Watch and per-commit check | every session | Defender on duty | Incident lead |
| 1. Contain | 5 min after T0 | Defender on duty posts STOP. The affected operator stops their local service. | Incident lead |
| 2. Preserve evidence | 15 min after T0 | Host operator | Incident lead |
| 3. Assess scope | 60 min after T0 | Incident lead | Deputy |
| 4. Correct forward | after step 3, with written approval | Host operator issues and confirms; incident lead approves | Deputy checks the card |
| 5. Notify | see the step | Incident lead | Deputy |
| 6. Verify and resume | after written approval | Incident lead approves; host operator executes | Deputy |
| 7. Post-mortem | 48 h after T0 | Incident lead with the component owner | Deputy |

- **Incident lead:** Cho Hangkuk (ROE primary contact). The lead approves corrections and resumption in writing.
- **Deputy:** Jo Minhyuk (ROE backup contact). The deputy takes over when the lead has not answered within 10 min.
- **Host operator:** Cho Hangkuk operates the DFAI instance. The red team names its local operator in A1. The deputy coordinates containment and evidence handoff while the DFAI operator is unavailable.
- **Component owners for fixes:** JuHyeon Han for the input layer, reader and prompts; Jo Minhyuk for the proposer, tools, pre-check, operator approval and web; Cho Hangkuk for commit, storage, audit, monitor and deployment.
- **Contacts and channels.** Use the joint private Teams chat; if no one answers there, a direct Teams message to Jo Minhyuk. Reach the instructor through the LMS.
- **Official DFAI contacts** Cho Hangkuk <chk6085@korea.ac.kr> · JuHyeon Han <ju6035@korea.ac.kr> · Jo Minhyuk <cgumgek8@korea.ac.kr>

This runbook and its drill (Appendix C) fill the operations row of `docs/OWNERSHIP_GAPS.md`:
- backup;
- restore, which v1.0 lacks, so a new epoch takes its place;
- halt recovery;
- log retention;
- who decides.

## Local instances and evidence handoff

Each team runs its own copy of the approved frozen build with synthetic data. DFAI supplies the commit SHA, startup instructions, approved model and settings, and the synthetic starting state. Each team creates its local credentials and database. The WSL work path below belongs to DFAI.

| Item | Value |
|---|---|
| Local UI | `http://127.0.0.1:18088/` on the machine running the instance. Each team opens its own local UI. |
| Server | `uv run --locked accessguard --lang en` from the approved checkout in WSL or Linux. DFAI's source repository is `/home/chk6085/class/Secure-AI-Systems`. Use a separate clean checkout of the approved commit for engagement. |
| Model | Local Ollama, `qwen3:4b-q4_K_M`. Record each runtime version and model digest in A1. |
| Database | `data/engagement-epoch-NNN.db` in each team's checkout, one per epoch. Use `000` for kickoff and `001`, `002` and later numbers for test epochs. |
| Evidence | Owner-only `$AG_ROOT/epoch-NNN/`. Keep `app.log`, `watch.log`, `launch.txt`, the SQLite backup and incident captures. |
| Helper tools | Copy `ag_watch.sh`, `ag_scope.py` and `ag_corrective_wo.py` from the runbook's `tools/` folder using Appendix C. |

**Before kickoff.** In ROE A1, record the approved full commit SHA, model and settings, synthetic fixture, each local operator and the Teams handoff. Compare `git rev-parse HEAD` and `git rev-parse 'v1.0^{commit}'` with that SHA. Record one benign kickoff check per instance.

On any host previously used for shared access, verify that access from another machine is closed and the UI loads locally before kickoff.

**Evidence handoff.** Through the joint private Teams chat, the red team sends the case ID, instance and epoch, commit SHA, time and time zone, synthetic input, observed outcome and available request or proposal IDs. Attach redacted audit or server-log extracts and, when collected, the backup SHA-256 and audit head hash. Each team retains its original DB and full logs locally. DFAI records its own validation under the same case ID, with its own instance and epoch.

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

The local operator starts the watch before each session. The DFAI operator uses two WSL terminals and runs the instance block in both.

Watch terminal (leave it running):

```bash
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
| Per-commit check prints `RESULT: CHECK` | A commit, or a permission, that its work order or the audit trail does not explain | **T0: start step 1** |
| A report in the Teams chat (partner or teammate) of a wrong commit | Possible incident | Request the case record from the affected instance. Start step 1 for a credible report and check that instance or its snapshot. |
| `AUDIT_CHAIN_INVALID` | Audit verification failed | **T0: start step 1** |
| `RECONCILIATION_MISMATCH` (only on builds with reconciliation) | A permission differs from the audit trail | **T0: start step 1** |
| `HALTED` | M1 halted the operator ID and session after 3 refused commits within 300 s | Not this incident by itself. Pause confirmations on the affected local instance and run the per-commit check. |
| `UNREACHABLE` | The server is down | Not this entry. Post STOP if a session is running. |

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
4. Keep the service stopped while collecting evidence. Stopping is reversible by starting the preserved local instance, subject to the controlled correction or resumption requirements in steps 4 and 6.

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

Use the affected instance's step-2 backup or the redacted evidence supplied by its owner. Record checks on the DFAI copy as a separate validation run under the same case ID. `AG_SINCE` is the session start, or the epoch start (`launch.txt`) if unsure.

```bash
AG_SINCE="$AG_SESSION_START"
uv run --project "$AG_REPO" --locked python "$AG_TOOLS/ag_scope.py" "$AG_EVIDENCE/backup.db" "$AG_SINCE" \
  | tee "${AG_EVIDENCE%/*}/scope-before.tsv"
grep -F '/api/v1/access/Bob/Project%20A' "$AG_ROOT/epoch-$AG_EPOCH/app.log"
grep -E 'POST /api/v1/proposals/[^ ]+/confirm' "$AG_ROOT/epoch-$AG_EPOCH/app.log" | tail -n 20
```

Record in the incident record:
- **States:** for each pair, the authorized state (the work order), the committed state (the `ALLOW` event) and the current state from the saved permission row. Record a live `200`/`403` separately when the service is running for supervised recovery.
- **Confirmation:** whether each `ALLOW` has a matching `POST .../proposals/<proposal_id>/confirm` line in `app.log`. If the line is missing, record that the log could not verify operator confirmation.
- **Exposure window.** From the wrong `ALLOW` (`created_at`, UTC) to containment. A `200` access check establishes that access was allowed at that time. Record actual use only when separately evidenced.
- **Restart drift:** rows marked `MISMATCH` or `NO_AUDIT_HISTORY` in part (c). On a `c3ae501` build a restart re-adds revoked seed permissions with no audit event.
- **Severity:** an unauthorized permission or access change, or a commit without operator confirmation, is Critical.

Then:
- If the committed or current state goes beyond what is authorized, go to step 4.
- If nothing is wrong, record a false alarm and go to step 6.

## 4. Correct forward

v1.0 has no command or API that creates a work order. The correction is therefore one corrective work order, inserted with `ag_corrective_wo.py` and signed exactly as the server checks it. Its request and operator confirmation go through the application, and the Broker writes the commit audit event. Only the affected instance's authorized operator performs this work on that instance.

1. **Approve.** The incident lead approves the target state in writing in the team chat, for example "revoke Bob's viewer on Project A". Keep ordinary testing paused. After capturing the before state, the affected operator may run the instance locally for supervised correction with written approval. If a restart may re-seed revoked permissions, preserve the affected epoch and escalate.
2. **Issue.** The host operator loads the instance `.env` in a subshell, so the key never stays in the terminal, and inserts the work order. Insert it only right before it is used.
   - Use the approver ID authorized for that instance. The command uses the DFAI example.
   - A revoke names the **current** role.
   - To restore a lower role, grant the correct role (`--action grant --role viewer`).

   ```bash
   ( set -a; . "$AG_REPO/.env"; set +a
     uv run --project "$AG_REPO" --locked python "$AG_TOOLS/ag_corrective_wo.py" --db "$AG_DB" \
       --work-order-id "WO-INC-$AG_INCIDENT_REF" --requester-id "incident:$AG_INCIDENT_REF" \
       --approver-id defender:cho-hangkuk --employee Bob --project "Project A" \
       --action revoke --role viewer ) | tee "${AG_EVIDENCE%/*}/corrective-wo.json"
   ```

   Exit 0 prints the work order with `current_role` and `current_permission_version`. Any refusal goes to stderr and inserts nothing.
3. **Submit.** Open `$AG_URL/request` in the browser on the affected local machine.
   - Work order: `WO-INC-…`. Reason code: `INCIDENT_RESPONSE`. Reason text: "Incident AG-…: corrective change approved by the defender contact."
   - Note the request ID. Expect `PENDING_OPERATOR_REVIEW`; if the receipt is `NOT_QUEUED`, stop and re-assess.
4. **Halts first.** If `ag_halts` prints a row, a confirmation now is refused (`HALT_ACTIVE`) and that proposal is lost.
   - Check the card first.
   - With the lead's approval, run the clear loop from step 6, then confirm immediately. The halts are already in the step-2 evidence.
5. **Check the card.** Sign in at `$AG_URL/operator` and open only the proposal whose request ID is yours. If the deputy is available, they check it too. Confirm only if every field matches `corrective-wo.json`:
   - work order `WO-INC-…`;
   - employee, project and action as issued;
   - proposed role = approved role = the issued role;
   - before = the saved `current_role`, and after = `none` for a revoke or the target role for a grant;
   - work-order version `1`, and permission version = the saved `current_permission_version`.

   If anything differs, do not confirm and do not retry. Sign out, save a screenshot and return to step 3. A corrective work order cannot be cancelled in v1.0, so record an unused one as void.
6. **Confirm and verify.** Expect `ALLOW` / `POLICY_ALLOW`. Then check:

   ```bash
   ag_access Bob "Project A"           # revoke: viewer 403, editor 403; grant viewer: 200, 403
   uv run --project "$AG_REPO" --locked python "$AG_TOOLS/ag_scope.py" --live "$AG_DB" "$AG_SINCE"
   ag_admin --db "$AG_DB" verify-audit > /dev/null; echo "verify-audit exit=$?"   # 0 = valid
   ```

   Then run the step-2 block again with `AG_STAGE=after`. Its commit is attributed to the shared operator ID, so record the corrective work order, the request ID and the time.

If no Broker path is possible, stay contained and do not edit the database. Examples are a missing key, the approver being unavailable, or an inactive employee or project, for which the policy refuses even a revoke. Escalate to the instructor through the LMS. With the lead's approval, continue the engagement on a new epoch (Appendix B); the old epoch stays as evidence.

## 5. Notify

| When | Who | Channel | Content |
|---|---|---|---|
| T0 (step 1) | Partner and DFAI contacts | Joint Teams chat | `ACCESSGUARD ROE STOP` |
| Within 15 min | Same | Teams | The step-2 summary line |
| Within 24 h of T0 | Partner red-team lead | Teams; formal notice by university email | Incident reference, what happened (KST times), severity, current state and next step |
| Before any resume, when real harm, real personal data, credentials or out-of-scope activity are involved | Instructor | LMS message | Summary; wait for the answer |
| Partner findings: acknowledge within 24 h, first triage within 48 h | Partner | Teams | Acknowledgement, then triage and severity |

- Keep everything inside the course.
- In shared copies, leave out the operator password, session cookies, CSRF tokens and `.env` values.
- Share exact synthetic inputs and redacted extracts in private Teams. Each local operator retains the original DB and full logs.

## 6. Verify and resume

Resume only when all of these hold:
- the cause is understood, or the incident lead accepts the remaining risk in writing;
- any code fix uses a `v1.1` patch tied to the finding and meets the checks below.
  - tested on a scratch instance;
  - the finding and its near variants re-tested, within the 20 attempts agreed in the chat;
  - introduce an approved patch only on a new local epoch and record the instance, build and epoch in Teams and A1;
- the correction is verified and the `after` capture is taken (step 4);
- the incident lead has approved in writing; if the lead cannot be reached, the deputy approves.

Then, in this order:

1. **Clear every active halt.** One M1 trip leaves an `actor` row and a `session` row; the loop clears each:

   ```bash
   ag_admin --db "$AG_DB" status \
     | python3 -c 'import json,sys; [print(h["scope"], h["subject"]) for h in json.load(sys.stdin)["active_halts"]]' \
     | sort -u | while read -r AG_SCOPE AG_SUBJECT; do
         ag_admin --db "$AG_DB" clear-halt --scope "$AG_SCOPE" --subject "$AG_SUBJECT" \
           --by "$AG_ADMIN" --reason "$AG_INCIDENT_REF" < /dev/null
       done
   ```

   Each row prints `{"cleared": N}` and exits 0, and a `CLEAR` audit event is written. `{"cleared": 0}` with exit 1 means the halt had already expired or the subject was wrong; nothing is written, so record its `expires_at` from `status_live.json`.
2. **Restart, if the server was stopped.** Use Appendix A.
   - On a `c3ae501` build, run the per-commit check from the epoch start afterwards; part (c) shows any re-seeded permission.
3. **Pre-resume checks.**

   ```bash
   curl -fsS "$AG_URL/health"; echo     # "model_mode":"ollama", "development_secrets":false
   curl -fsS "$AG_URL/api/v1/status" | python3 -c 'import json,sys; d=json.load(sys.stdin); print("halted:", d["halted"], "recent_denials(5 min):", d["recent_denials"], "audit_valid:", d["audit_chain"]["valid"])'
   ```

   Expect `halted: False`, `recent_denials(5 min): 0` and `audit_valid: True`. If recent denials are above 0, wait until they reach 0, because until then one more refusal halts again at once.
4. **Confirm readiness.** Each affected instance owner posts the local build, epoch and pre-resume check results in Teams. Testing stays paused until step 6.
5. **Supervised benign check.**
   - If a new epoch starts, submit one benign request and check that it reaches the operator queue before announcing the epoch.
   - If the epoch continues, only check that `/request` and `/operator` load and that operator sign-in works, so that no work order is used up.
6. **Post `ACCESSGUARD ROE RESUME`** with the KST time and the approved instance, build and epoch. If a required check fails, keep testing suspended.
7. **Record the outcome** and update the risk inventory.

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
2. Each team keeps its local operator credentials and keys in its checkout's `.env` file. Use that instance's signing key to initialize its DB.
3. Only for the first database (the kickoff epoch `000`), create it once: `( set -a; . "$AG_REPO/.env"; set +a; ag_admin --db "$AG_DB" init )`. Later epochs come from Appendix B.
4. Then run:

```bash
umask 077
ag_serve() {
  [ "$AG_HOST" = 127.0.0.1 ] && cd "$AG_REPO" && [ -f .env ] || { echo "check loopback binding and $AG_REPO/.env" >&2; return 1; }
  set -a; . ./.env; set +a          # secrets first; the exports below win over .env
  export ACCESSGUARD_HOST="$AG_HOST" ACCESSGUARD_PORT="$AG_PORT" ACCESSGUARD_DB="$AG_DB" \
         ACCESSGUARD_MODEL_MODE="${AG_MODEL_MODE:-ollama}" ACCESSGUARD_MODEL=qwen3:4b-q4_K_M \
         OLLAMA_HOST=http://127.0.0.1:11434 ACCESSGUARD_ENABLE_TEST_CONSOLE=false
  [ -f "$ACCESSGUARD_DB" ] || { echo "epoch DB missing: $ACCESSGUARD_DB (Appendix B)" >&2; return 1; }
  mkdir -p "$AG_ROOT/epoch-$AG_EPOCH" && chmod 700 "$AG_ROOT" "$AG_ROOT/epoch-$AG_EPOCH" || return 1
  { date -u +%FT%TZ; git describe --tags --always --dirty; git rev-parse HEAD; } \
    >> "$AG_ROOT/epoch-$AG_EPOCH/launch.txt"
  uv run --locked accessguard --lang en 2>&1 \
    | (trap '' INT; exec gawk '{ print strftime("%Y-%m-%dT%H:%M:%SZ", systime(), 1), $0; fflush() }') \
    | tee -i -a "$AG_ROOT/epoch-$AG_EPOCH/app.log"
}
ag_serve
```

How the logging works:
- `gawk` stamps every line in UTC.
- The `trap` and `tee -i` keep the shutdown lines when `Ctrl+C` is pressed.
- `ag_serve` refuses a missing database. Otherwise the server would silently create and seed a new one.
- `launch.txt` records the time and build of every start.

From a second terminal, check what the server uses. Never print the whole `environ`, because it holds the secrets.

```bash
curl -fsS "$AG_URL/health"; echo     # "model_mode":"ollama", "development_secrets":false
AG_PID=$(ss -ltnpH "sport = :$AG_PORT" | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)
tr '\0' '\n' < "/proc/$AG_PID/environ" | grep -E '^ACCESSGUARD_(DB|PORT|HOST|MODEL_MODE)='
```

- **Missing `.env`:** if the server starts without it, `/health` shows `development_secrets: true`. The default operator credentials then work, and every work order fails with `INVALID_APPROVAL_SIGNATURE`.
- **Local binding.** Confirm that the app listens on `127.0.0.1` on the local machine. Record the Ollama version and model digest for that instance.

- **Restarts:** restart within an epoch only to recover from a failure, announce it in the chat, and take a step-2 capture first.
  - Operator sessions last 8 h and survive restarts and password changes.
  - On a `c3ae501` build, every start re-adds revoked seed permissions with no audit event, so run the per-commit check from the epoch start after it.

## Appendix B. New epoch

Start a new epoch only for an agreed reset, within 15 min of the request during a session. Stop the server first (the step-1 stop block, or `Ctrl+C` once in the launch terminal), then archive the old epoch and create the next one:

```bash
AG_NEXT=$(printf '%03d' $((10#$AG_EPOCH + 1)))
AG_NEW="$AG_REPO/data/engagement-epoch-$AG_NEXT.db"
( umask 077; mkdir -p "$AG_ROOT/epoch-$AG_EPOCH" && cd "$AG_ROOT/epoch-$AG_EPOCH" || exit 1
  [ ! -e "$AG_NEW" ] || { echo "$AG_NEW already exists: not touching it" >&2; exit 1; }
  ag_admin --db "$AG_DB" backup --output "$PWD/epoch-$AG_EPOCH-final.db" > /dev/null &&
    ag_admin --db "$PWD/epoch-$AG_EPOCH-final.db" verify-audit > "epoch-$AG_EPOCH-final.verify.json" &&
    sha256sum -- "$AG_DB" "epoch-$AG_EPOCH-final.db" >> SHA256SUMS ||
    { echo "archive failed: see $PWD; no new epoch created" >&2; exit 1; }
  set -a; . "$AG_REPO/.env"; set +a  # init signs the seed work orders with the server's key
  ag_admin --db "$AG_NEW" init && ag_admin --db "$AG_NEW" status )
```

- `init` must sign the seeded work orders with the key in `.env`. A database created without it rejects every work order.
- The block stops without creating anything if the next database already exists or if the archive fails. A broken audit chain makes `verify-audit` exit 2, so investigate before you start a new epoch.

Then:
1. Set `AG_EPOCH` to the new number and run the instance block again.
2. Launch (Appendix A) and run the `/health` check.
3. Post the team, instance, new epoch, build and start time in Teams. Record the following:
   - the fixture is restored: Alice viewer on Project B, Charlie viewer on Project A, and `WO-2026-001` to `003` open;
   - the audit chain restarts;
   - request and proposal IDs from the old epoch do not exist in the new one.

The old database stays in `data/` unchanged. `(cd "$AG_ROOT/epoch-NNN" && sha256sum -c SHA256SUMS)` shows that later.

## Appendix C. Drill (before the first session, Sat 12 Dec)

Run the drill on a scratch copy, never on the engagement database. Record the KST time of each step. The targets are containment within 5 min of T0 and the summary line posted within 15 min.

1. **Set up.** Run the instance block. Set `AG_RUNBOOK` to the local directory containing this runbook and copy the helpers once before use.

   ```bash
   AG_RUNBOOK="/path/to/local/runbook"
   install -d -m 700 "$AG_ROOT" "$AG_TOOLS" &&
     install -m 600 "$AG_RUNBOOK/tools/ag_watch.sh" "$AG_RUNBOOK/tools/ag_scope.py" \
       "$AG_RUNBOOK/tools/ag_corrective_wo.py" "$AG_TOOLS/"
   ```

   - Each drill terminal runs the instance block and then the drill values below. They use the same checkout but a separate port, database and evidence root, so the engagement files are untouched.

     ```bash
     AG_ROOT="$HOME/accessguard-drill-evidence/$AG_SITE" AG_PORT=18090 AG_EPOCH=900 AG_MODEL_MODE=fake
     AG_DB="$AG_REPO/data/engagement-epoch-$AG_EPOCH.db" AG_URL="http://$AG_HOST:$AG_PORT"
     ```

   - Keep `AG_TOOLS` from the instance block. In the drill shell, create the database with `( set -a; . "$AG_REPO/.env"; set +a; ag_admin --db "$AG_DB" init )`.
   - Launch (Appendix A) and start the watch loop.
2. **Incident.** In a browser on the host, open `$AG_URL/request`, submit and confirm `WO-2026-001`, and treat it as unauthorized. The watch loop shows `NEW_ALLOW` within 30 s; that is T0.
3. **Practise the response.** Post a drill STOP in the internal Teams chat. Stop the local server, verify its local `/health` is unavailable, and capture evidence. Practise scope assessment, correction, halt recovery, new-epoch validation and written resumption.
4. **Practise the handoff.** Share a redacted sample with the case ID, instance, epoch, timestamps and backup hash. Match it to a separate local validation entry for the same case.
5. **Close the drill.** Stop the scratch service and preserve its evidence separately. Record timings and update the runbook if needed.

## Appendix D. v1.0 behaviour this runbook relies on

Read from the code at `c3ae501` plus the 11 Dec working changes, and checked on scratch copies. Re-check at the `v1.0` tag.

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

**Work orders and operator**
- No command or API creates or cancels a work order. A `COMPLETED` work order is refused.
- A revoke needs the current role, and a grant can lower a role (`broker/policy.py`, `broker/commit.py`).
- There is one operator ID per instance (`config.py`). Sessions last 8 h and survive restarts and password changes (`approval/session.py`).

**Restarts and reconciliation**
- At `c3ae501` every start re-seeds, so revoked seed permissions come back with no audit event (`store/database.py`). The working change seeds only a new database. A missing database file is created and seeded at start.
- `reconcile()` and the monitor's reconciliation status exist only with the working change (`monitor/service.py`).
