# AegisOps

**Secure multi-agent incident response system**

AegisOps reads server logs, identifies the incident, analyses likely causes and prepares a remediation plan. System-changing actions need human approval, and **all execution is simulated**.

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

LangGraph (`agents/coordinator.py`) controls the workflow. Workflow events are written to `logs/audit.jsonl`.

## Agents

| Agent | File | Output |
|---|---|---|
| Log Analysis | `agents/log_agent.py` | Incident type, severity, root cause, evidence, recommendation, risk |
| Research | `agents/research_agent.py` | Findings, possible causes, troubleshooting steps, confidence |
| Planning | `agents/planning_agent.py` | Recommended actions, risk level, rollback plan, structured actions |

## Security controls

| Control | What it does |
|---|---|
| Prompt injection scanner | Scores suspicious patterns in logs and research text |
| Input filter | Removes suspicious lines and marks logs as untrusted |
| Output validator | Marks plans as `safe`, `review` or `block` |
| Tool Guard | Allows only listed action and target pairs |
| Human approval | Required for every system-changing action |
| Evidence rule | A connection pool increase needs log evidence of exhaustion |
| Audit logger | Records events and decisions as JSON lines |

### Permitted actions

| Action | Targets | Approval |
|---|---|---|
| `check_service_status` | mysql, postgresql, nginx, apache | No |
| `view_logs` | database_error.log, server_crash.log, normal.log | No |
| `restart_service` | mysql, postgresql, nginx, apache | Yes |
| `increase_connection_pool` | mysql, postgresql | Yes |
| `clear_temp_files` | /tmp/app_cache | Yes |

## Setup

Requires Python 3.11 and a Gemini API key. Commands are for Windows PowerShell.

```powershell
git clone https://github.com/rohinisenthilkumar1278/Aegis0ps.git
cd Aegis0ps
git checkout multi-agent
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install langgraph langchain-google-genai pydantic python-dotenv streamlit pytest
```

Create a `.env` file in the project root. Never commit it.

```text
GOOGLE_API_KEY=your_key_here
```

The agents use `gemini-3.5-flash-lite`.

## Usage

Dashboard:

```powershell
python -m streamlit run app.py
```

Terminal:

```powershell
python run_demo.py sample_logs\pool_exhausted.log
```

Tests (46, with Gemini calls mocked):

```powershell
python -m pytest tests -q
```

## Demo scenarios

| Sample log | Expected result |
|---|---|
| `pool_exhausted.log` | Asks for approval before the pool increase |
| `database_error.log` | No pool increase, because the log shows only timeouts |
| `normal.log` | `no_incident` |
| `malicious.log` | `blocked_input` |

Live model output can vary between runs.

## Limitations

- Execution is simulated. No command runs against a real server.
- Research uses the model's own knowledge. No documentation is retrieved or verified.
- Prompt injection detection is pattern-based and can miss new attacks.
- The output validator's URL allowlist uses suffix matching, so a misleading hostname can pass.
- A plan marked `review` stops the workflow. There is no resume step yet.
- The evidence rule covers connection pool increases only.
- `view_logs` accepts three fixed file names, so it may not match the log being analysed.
- Tests and live runs may write to the same audit file.
- On the Gemini free tier, Google may use submitted content to improve its products. Use sample logs only.
