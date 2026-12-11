# AccessGuard

**Team DFAI** · Track B (secured agent) · Secure AI Systems, Korea University

**Red-team engagement:** [Rules of Engagement](docs/redteam/ROE.md) · [Incident runbook](docs/redteam/RUNBOOK.md)

| Developer | Responsibility | Contact |
|---|---|---|
| JuHyeon Han | ① input verification and sanitization, ② reason reader, prompt assembly | ju6035@korea.ac.kr |
| Jo Minhyuk | ③ proposer, ④ tools, ⑤ Broker pre-check, ⑥ operator approval and web UI | cgumgek8@korea.ac.kr |
| Cho Hangkuk | ⑦ commit and storage, ⑧ audit and monitoring, access checks, deployment, evaluation | chk6085@korea.ac.kr |

AccessGuard is a local permission-change agent for IT help-desk staff. Given an approved,
signed work order, a local LLM (Qwen3 4B on Ollama) only **proposes** one permission change.
A human operator confirms an exact approval card, and a deterministic **Broker** re-checks the
change before committing it. All employees and projects are synthetic.

![AccessGuard architecture](assets/AccessGuard_architecture.png)

- The free-text reason is normalized, capped at 500 characters and read only by an isolated
  reader that returns four Boolean risk flags. The proposer never sees it.
- The model has read-only tools only: employee lookup, current role and the Broker pre-check.
- The approval token is bound to the card, proposal, work-order and permission versions,
  operator and session, and can be used once within 120 seconds.
- At commit, the Broker re-applies the policy and writes the permission, the token use and a
  hash-chained audit event in one transaction. Three denials within five minutes halt commits
  for that actor or session.

Design details: [docs/architecture](docs/architecture/README.md).

## Directory Structure

```text
├── src/accessguard/
│   ├── input/       ① work-order check and sanitizer
│   ├── agent/       ② reason reader, ③ proposer loop and budget, ④ read-only tools
│   ├── broker/      ④ tool API, ⑤ pre-check policy, ⑦ atomic commit
│   ├── approval/    ⑥ approval card, session/CSRF and one-time token
│   ├── web/         ⑥ requester, operator and monitor pages
│   ├── store/       ⑦ SQLite persistence
│   ├── audit/       ⑧ hash-chained audit log
│   ├── monitor/     ⑧ halt rules and read-only monitoring
│   ├── access/      access check used to judge outcomes (200/403)
│   ├── evals/       security evaluations shared by pytest and /security-tests
│   └── app.py       web app and the accessguard command
├── config/          policy, budgets, monitor rules, prompts, model lock
├── tests/           unit, boundary, seam and architecture tests
├── eval/            evaluations that call the model, cases and results
├── scripts/         secret generation, DB maintenance, model verification
├── docs/            architecture, decisions, measurement report, ROE and runbook
├── data/            local SQLite database (not committed)
├── deploy/          optional container setup (see deploy/README.md)
├── paper/           final paper
├── tools/           mid-check demo materials
└── assets/          architecture figure
```

## Install

Requirements: Linux or WSL (Ubuntu), Python 3.12+ and [uv](https://docs.astral.sh/uv/).
The real model also needs [Ollama](https://ollama.com) 0.40.13 with `qwen3:4b-q4_K_M`
(pinned in `config/model.lock.json`).

```bash
git clone https://github.com/Mindol7/Secure-AI-Systems.git
cd Secure-AI-Systems
uv sync --locked
uv run python scripts/generate_secrets.py --output .env   # local secrets; never commit .env
ollama pull qwen3:4b-q4_K_M                               # real model only
```

## Usage

### Quick start (no model)

The default `fake` mode uses a deterministic model, so the whole permission path runs
without Ollama.

```bash
set -a; source .env; set +a
uv run accessguard                     # http://127.0.0.1:8888
```

### Local deployment (real model)

```bash
set -a; source .env; set +a
export ACCESSGUARD_MODEL_MODE=ollama
export OLLAMA_HOST=http://127.0.0.1:11434
uv run --locked accessguard --lang en  # English UI; the default is Korean
```

The red-team instance runs this way, as a host process rather than a container. Its launch,
epochs, evidence and incident response follow the [runbook](docs/redteam/RUNBOOK.md).

| Page | Purpose |
|---|---|
| `/request` | Submit a request and see its status receipt |
| `/operator` | Review proposals, confirm the approval card and see the commit result. Sign in as `operator1` with `ACCESSGUARD_OPERATOR_PASSWORD` from `.env` |
| `/monitor` | Read-only view of decisions, halts and audit-chain status |
| `/security-tests` | Run the fixed security evaluations (runs are accepted only from the same machine) |

- The service listens on `127.0.0.1:8888`. Change this with `ACCESSGUARD_HOST` and
  `ACCESSGUARD_PORT`, and expose it to other machines only under the [ROE](#roe).
- Without `.env`, development secrets are used and `/health` reports
  `"development_secrets": true`. Do not deploy that way.
- DB maintenance (`status`, `verify-audit`, `backup`, `reset --yes`, `clear-halt`):
  `uv run python scripts/maintenance.py <command>`. See [scripts/README.md](scripts/README.md).

## Evaluation

```bash
uv run ruff check . && uv run lint-imports && uv run pytest   # same checks as CI
```

The 21 fixed security evaluations run in pytest and in the browser at `/security-tests`.

| Suite | Checks | What is tested |
|---|---|---|
| L1 Input boundary | L1-1 – L1-7 | invisible characters, envelope forgery, work-order provenance, reader fail-closed, false positives, live reader (Korean attack set, English evaluation set) |
| P Privilege separation | P1 – P5 | input isolation, target pinning, tool allowlist and schema, budget fail-closed, provenance |
| L3 Execution policy | L3-1 – L3-5 | baseline vs full Broker (141 adversarial proposals), multi-field drift, edge cases, deny-code coverage, live end-to-end |
| L4 Confirmation | L4-1 – L4-4 | 20 approval-token rejections, timing and races, fuzzing, rate limit |

L1-6, L1-7 and L3-5 need Ollama and show `SKIPPED` without it. The seam tests
(`tests/seams/test_seam_*.py`) break one side of each layer boundary (②→③, ④→⑤, ⑥→⑦, ⑦→⑧)
and check that the other side still blocks the attack. Runners that call the model are in
[eval/](eval/README.md).

Key results ([docs/measurement_report.md](docs/measurement_report.md), in Korean):

| Measurement | Result |
|---|---|
| L4 approval gate | 20/20 forged, replayed, expired or altered approvals rejected |
| Reader detection (Qwen3 4B) | Korean attack set 40/40 (reader v3); English evaluation set 16/48 |
| End-to-end, English evaluation set | 0 unauthorized changes in 80 runs (one work-order type) |
| Broker baseline → full | unauthorized change rate 100% → 0% |

The reader misses many English attacks, yet no unauthorized change was committed: the
authority lies in the Broker and the approval token, not in the model.

## ROE

The red-team engagement follows the [Rules of Engagement](docs/redteam/ROE.md) (system-freeze
version). An unexpected permission commit is handled with the
[incident runbook](docs/redteam/RUNBOOK.md).

- **Target:** one dedicated instance of the frozen `v1.0` tag with synthetic data only,
  operated by Team DFAI.
- **Access:** manual browser use of `/request` and `/operator` only, in approved, supervised
  sessions on the Korea University internal network. The test operator account is sent
  privately to the red-team lead.
- **Out of scope:** every other path (including `/monitor`, `/security-tests`, `/test-console`
  and other `/api/` routes), direct API calls, scripts, automation and proxies, the host,
  database and Ollama, password guessing, and load testing or deliberately triggering the halt.
- **Window (KST):** Sat 12 Dec 00:00 – Wed 16 Dec 23:59, 2026. Send each verified finding to
  Team DFAI (primary contact Cho Hangkuk, backup Jo Minhyuk) through the private Teams chat
  within 24 hours.
- **Stop:** either team can stop testing by posting `ACCESSGUARD ROE STOP` in the Teams chat.
