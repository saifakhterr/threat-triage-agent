# Agentic Threat Triage System

[![CI](https://github.com/saifakhterr/threat-triage-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/saifakhterr/threat-triage-agent/actions/workflows/ci.yml)

An autonomous security triage agent built on Claude's tool-use API. It ingests
labeled network-flow records from the Kaggle
[Cybersecurity Intrusion Detection Dataset](https://www.kaggle.com/datasets/dnkumars/cybersecurity-intrusion-detection-dataset)
(`cybersecurity_intrusion_data.csv`, 9,537 records) and, per record, reasons
over the flow's risk signals and commits to a triage decision by calling one
of four tools — the same enrich/reason/decide/report loop a SOC triage
pipeline would run, minus any execution of real infrastructure actions.

Because the dataset is labeled (`attack_detected`), `report.py` scores the
agent's decisions against ground truth: agreement %, a confusion matrix
(false positives / false negatives), and a separate abstention rate for
records the agent declined to call either way.

## Architecture

```
cybersecurity_intrusion_data.csv
        │
        ▼
   ┌───────────┐   validated FlowRecord objects
   │ ingest.py │   (malformed rows collected as IngestError, not fatal)
   └─────┬─────┘
         ▼
   ┌───────────┐   + derived risk signals (failed_login_ratio,
   │ enrich.py │     high_ip_reputation_risk, unencrypted,
   └─────┬─────┘     excessive_failed_logins, risk_flags)
         ▼
   ┌───────────┐   builds prompt (raw fields + derived signals),
   │ agent.py  │   calls Claude with tool_choice forcing one of
   └─────┬─────┘   the 4 tools (or replays canned.py in --offline)
         │
         ▼           tools.py: JSON schemas + validation for
   ┌────────────┐    escalate / auto_close / request_more_info /
   │  Decision  │    recommend_quarantine
   └─────┬──────┘
         ▼
   ┌───────────┐   compares Decision.tool_name vs. attack_detected:
   │ report.py │   agreement %, confusion matrix, abstention rate
   └───────────┘
         ▼
   reports/summary.json + console summary
```

Module responsibilities:

| Module | Responsibility |
|---|---|
| `models.py` | Typed pydantic schemas shared across every stage (`FlowRecord`, `EnrichedRecord`, `Decision`, `IncidentReport`, `IngestError`) |
| `ingest.py` | Parses the CSV into validated `FlowRecord`s; malformed rows are skipped and collected, not fatal |
| `enrich.py` | Pure, deterministic derived-signal computation (no LLM) — testable independently of the agent |
| `tools.py` | JSON tool schemas for the 4 decision tools, plus input validation and the tool→predicted-label mapping used for scoring |
| `agent.py` | Builds the per-record prompt, runs the Anthropic tool-use call (or the offline path), retries on transient API errors |
| `canned.py` | `--offline` support: record-and-replay fixtures (`data/canned_responses.json`) with a deterministic rule-based stub fallback for any session not recorded |
| `report.py` | Scores decisions against `attack_detected`: confusion matrix, agreement %, abstention rate |
| `cli.py` | Typer entrypoint wiring the above into one `run` command |

## How the agent decides

For each session, the agent is given the raw flow fields plus four derived
signals computed in `enrich.py`:

- **`failed_login_ratio`** — `failed_logins / login_attempts`, capped at 1.0
- **`high_ip_reputation_risk`** — `ip_reputation_score >= 0.7`
- **`unencrypted`** — `encryption_used == "None"` (~20% of sessions)
- **`excessive_failed_logins`** — `failed_login_ratio >= 0.5`

The agent is instructed to reason over the *combination* of signals rather
than any single disqualifying one, then commit to exactly one tool call
(`tool_choice: {"type": "any"}` forces a tool call every time — no free-text
non-answers):

- **`escalate`** — confirmed/high-likelihood attack, needs analyst review now. Requires a `severity` and `key_indicators`.
- **`auto_close`** — benign, no action needed.
- **`request_more_info`** — evidence is genuinely ambiguous; defer rather than guess. Requires `missing_context`.
- **`recommend_quarantine`** — a **recommendation only**. The agent never executes infrastructure actions (no real quarantine, no real IP block) — it surfaces `recommended_action` for a human to act on.

Every tool call requires a `confidence` (0–100) and a `justification` string,
which is validated (`tools.validate_tool_input`) before being trusted.

### Scoring

`escalate` and `recommend_quarantine` both count as "predicted attack";
`auto_close` counts as "predicted benign"; `request_more_info` is excluded
from the confusion matrix entirely and reported as a separate abstention
rate. This mirrors how a SOC would treat "I need more context" as different
from a wrong call.

## Setup

```bash
python -m venv .venv
.venv/Scripts/activate        # or source .venv/bin/activate on macOS/Linux
pip install -e ".[dev]"
cp .env.example .env          # then fill in ANTHROPIC_API_KEY
```

`.env`:

```
ANTHROPIC_API_KEY=sk-ant-...
ANTHROPIC_MODEL=claude-sonnet-4-6
```

The model name is always read from `ANTHROPIC_MODEL` (default
`claude-sonnet-4-6`) — never hardcoded in source.

## Usage

```bash
# Offline demo, no network, no API key needed, first 50 records
triage-agent --offline --limit 50

# Live run against the real API, first 50 records (default demo size)
triage-agent --limit 50

# Live run, and record responses for later offline replay
triage-agent --limit 50 --record

# Full dataset (9,537 records) -- never the default, must opt in
triage-agent --all --offline
```

Output, on every run:

- A console summary (confusion matrix, agreement %, abstention rate)
- `reports/summary.json` — the same data, machine-readable
- `reports/summary.md` — a plain Markdown report (renders natively on GitHub):
  aggregate stats, a confusion matrix table, and a session-by-session table
  with each decision, confidence, and a justification excerpt

## Testing

```bash
pytest
mypy src/
```

`tests/` covers CSV ingestion (including malformed-row handling), the derived
risk-signal thresholds, tool schema validation, the offline agent path
(recorded fixture + stub fallback), and the confusion-matrix/agreement-rate
math in `report.py`.
