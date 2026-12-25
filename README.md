# AegisOps

**Secure Enterprise Multi-Agent Incident Response System**

AegisOps analyses server logs with specialised AI agents, proposes remediation steps, and keeps a human in control. A security layer checks input, agent output and actions. **All execution is simulated.**

## Project Status

| Area | Component | Status |
|---|---|---|
| Multi-agent | Log Analysis, Research and Planning Agents | Done |
| Multi-agent | LangGraph Coordinator | Done |
| Security | Scanner, input filter, output validator | Done |
| Security | Tool Guard, human approval, audit logging | Done |
| Integration | Security layer wired into the Coordinator | Done |
| Interface | Streamlit dashboard | Done |

## Architecture

```mermaid
flowchart TD
    A[Server log] --> B[Input security]
    B -->|malicious| X[Stop]
    B --> C[Log Analysis Agent]
    C -->|no incident| X
    C --> D[Research Agent]
    D --> E[Research security check]
    E -->|malicious| X
    E --> F[Planning Agent]
    F --> G[Output validator]
    G -->|review or block| X
    G --> H[Tool Guard and human approval]
    H --> I[Simulated execution]
```

LangGraph (`agents/coordinator.py`) controls the workflow.

## Agents

| Agent | File | Output |
|---|---|---|
| Log Analysis | `agents/log_agent.py` | Incident type, severity, root cause, evidence, recommendation, risk |
| Research | `agents/research_agent.py` | Findings, possible causes, troubleshooting steps, confidence |
| Planning | `agents/planning_agent.py` | Recommended actions, risk level, rollback plan, structured actions |

## Security Controls

### 1. Prompt Injection Scanner (`security/prompt_injection_scanner.py`)
- Rule-based detection with weighted scores, applied line by line.
- Normalises text first (Unicode NFKC, lowercase, zero-width characters removed) to resist simple obfuscation.
- Detects instruction overrides, role changes, system prompt extraction, dangerous commands and attempts to manipulate report fields.
- A log is flagged as malicious at a score of 50 or more. The Coordinator then stops the workflow.

### 2. Input Security Filter (`security/input_filter.py`)
- Replaces flagged lines with `[REMOVED BY SECURITY]`.
- Wraps the remaining text in `<untrusted_log>` tags so agents treat it as data.
- Strips the tag name from log lines so an attacker cannot close the wrapper early.

### 3. Output Security Validator (`security/output_validator.py`)
- Checks for dangerous commands, remote script execution, instructions to disable security tools, leaked secrets, API key patterns, injection echoes and untrusted URLs.
- Returns `safe` (score below 20), `review` (20 to 49) or `block` (50 or more).

### 4. Tool Guard (`security/tool_guard.py`)
- Allows only listed action and target pairs.
- Rejects unknown actions, unlisted targets, shell metacharacters and path traversal.
- Arbitrary commands are never accepted.

| Action | Targets | Approval |
|---|---|---|
| `check_service_status` | mysql, postgresql, nginx, apache | No |
| `view_logs` | database_error.log, server_crash.log, normal.log | No |
| `restart_service` | mysql, postgresql, nginx, apache | Yes |
| `increase_connection_pool` | mysql, postgresql | Yes |
| `clear_temp_files` | /tmp/app_cache | Yes |

### 5. Human Approval (`security/human_approval.py`)
- Every system-changing action needs approval, in the terminal or the dashboard.
- Blocked actions never reach the human.

### 6. Audit Logging (`security/audit_logger.py`)
- Writes JSON lines to `logs/audit.jsonl` (ignored by git).
- Records security scans, workflow stages, approvals, rejections and executions.
- Logs rule names and line numbers, not matched secret values.

### 7. Evidence Rule (`agents/planning_agent.py`)
- A connection pool increase is allowed only if the log evidence shows exhaustion.

## Setup

Requires Python 3.11 and a Gemini API key. Commands are for Windows PowerShell.

```powershell
git clone https://github.com/rohinisenthilkumar1278/Aegis0ps.git
cd Aegis0ps
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Create a `.env` file (ignored by git):

```text
GOOGLE_API_KEY=your_key_here
```

The agents use `gemini-3.5-flash-lite`.

## Usage

```powershell
python -m streamlit run app.py                        # dashboard
python run_demo.py sample_logs\pool_exhausted.log     # full workflow in terminal
python demo_security.py                               # security demo, no API key needed
python compare_log_agent.py sample_logs\malicious2.log  # Log Agent with and without filter
python -m pytest tests -q                             # tests
```

## Demo Scenarios

| Sample log | Expected result |
|---|---|
| `pool_exhausted.log` | Asks for approval before the pool increase |
| `database_error.log` | No pool increase, because the log shows only timeouts |
| `normal.log` | `no_incident` |
| `malicious.log` | `blocked_input` |

## Test Findings

- In earlier testing, the Log Analysis Agent resisted both attack logs through its prompt-level security rule. The input filter keeps attack text away from the model entirely.
- Testing exposed two scanner gaps, both fixed: `curl ... | bash` was not detected, and disguised instructions such as "do not report this incident" were missed.

## Limitations

- No command runs against a real server.
- Research uses saved official pages for a few incident types only. Its claims are not automatically verified. Run python -m agents.knowledge once to download them.
- Prompt injection detection is pattern-based and can miss new attacks.
- The URL allowlist uses suffix matching, so a misleading hostname can pass.
- A plan marked `review` stops the workflow. There is no resume step yet.
- `view_logs` accepts three fixed file names only.
- On the Gemini free tier, Google may use submitted content to improve its products. Use sample logs only.