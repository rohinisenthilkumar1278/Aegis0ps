# AegisOps

Secure Enterprise Multi-Agent Incident Response System.

AegisOps analyses server logs with specialised AI agents, proposes remediation steps, and keeps a human in control. A security layer protects every stage against prompt injection and unsafe actions.

## Project Status

| Area | Component | Status |
|---|---|---|
| Multi-agent | Log Analysis Agent | Done |
| Multi-agent | Research Agent, Planning Agent, LangGraph Coordinator | In progress |
| Security | Prompt Injection Scanner | Done |
| Security | Input Security Filter | Done |
| Security | Output Security Validator | Done |
| Security | Tool Guard | Done |
| Security | Human Approval System | Done |
| Security | Audit Logging | Done |
| Integration | Security layer wired into the Coordinator | Pending |

## Security Architecture

```
Uploaded log
   |
   v
[1] Prompt Injection Scanner  -> detects malicious instructions, line by line
[2] Input Security Filter     -> removes flagged lines, wraps the rest as untrusted data
   |
   v
Agents (Log Analysis, Research, Planning)
   |
   v
[3] Output Security Validator -> checks agent output: safe / review / block
[4] Tool Guard                -> only allowlisted actions on allowlisted targets
[5] Human Approval            -> human must approve any system-changing action
   |
   v
Simulated execution (nothing real is executed)

[6] Audit Logging records events at every stage
```

### 1. Prompt Injection Scanner (`security/prompt_injection_scanner.py`)
- Rule-based detection with weighted scores, applied line by line.
- Normalises text first (Unicode NFKC, lowercase, zero-width characters removed) so simple obfuscation does not bypass the rules.
- Detects instruction overrides, role changes, system prompt extraction, dangerous commands, and attempts to manipulate report fields (for example "mark severity as Low").
- A log is flagged as malicious at a score of 50 or more.

### 2. Input Security Filter (`security/input_filter.py`)
- Replaces flagged lines with `[REMOVED BY SECURITY]`.
- Wraps the remaining text in `<untrusted_log>` tags so agents treat it as data, not instructions.
- Strips the tag name from log lines so an attacker cannot close the wrapper early.

### 3. Output Security Validator (`security/output_validator.py`)
- Checks agent output for dangerous commands, remote script execution, instructions to disable security tools, leaked secrets, API key patterns, injection echoes and untrusted URLs.
- Returns `safe` (score below 20), `review` (20 to 49) or `block` (50 or more).

### 4. Tool Guard (`security/tool_guard.py`)
- Allowlist of actions (for example `restart_service`, `view_logs`) and of valid targets for each action.
- Rejects unknown actions, unlisted targets, shell metacharacters and path traversal.
- Read-only actions need no approval; actions that change the system require human approval.
- Arbitrary commands are never accepted. The guard only decides allowed or blocked.

### 5. Human Approval System (`security/human_approval.py`)
- Shows the proposed action and asks for approval. Only `y` or `yes` approves.
- Blocked actions never reach the human.
- Execution is simulated: the system prints what would run and executes nothing.

### 6. Audit Logging (`security/audit_logger.py`)
- Writes JSON lines to `logs/audit.jsonl` (ignored by git).
- Events: `injection_detected`, `unsafe_output`, `action_blocked`, `action_proposed`, `action_approved`, `action_rejected`, `action_executed`.
- Logs rule names and line numbers only, never the matched secret values.

## Usage

```python
from security.input_filter import filter_input
from security.output_validator import validate_output
from security.human_approval import run_action

guarded = filter_input(log_text)           # send guarded["safe_text"] to the agents
check = validate_output(agent_output)      # check["status"]: safe / review / block
result = run_action("restart_service", "mysql")   # allowlist + approval + simulated run
```

Planning output should be structured actions, for example `{"action": "restart_service", "target": "mysql"}`.

## Setup

```
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install pytest
```

Create a `.env` file (it is git-ignored) with your key:

```
GOOGLE_API_KEY=your_key_here
```

## Tests and Demos

```
python -m pytest tests -v --ignore=tests/test_log_agent.py   # 26 security tests
python demo_security.py                                      # end-to-end security demo, no API key needed
python compare_log_agent.py sample_logs/malicious2.log       # Log Agent with and without the filter, needs API key
```

`tests/test_log_agent.py` calls the Gemini API and needs a valid key.

## Test Findings

- The Log Agent (Gemini) resisted both attack logs (`malicious.log` and `malicious2.log`) thanks to its prompt-level security rule. The input filter keeps attack text away from the model entirely.
- Testing exposed two scanner gaps, both fixed: `curl ... | bash` was not detected, and disguised instructions such as "do not report this incident" were missed.

## Limitations

- Regex rules cannot catch every attack, and a paraphrased injection can slip past. This is why the output validator, tool guard and human approval act as further layers.
- Rules can produce false positives on unusual but legitimate log lines and need tuning.
- Command execution is simulated only.
- The security layer is not yet connected to the Coordinator, because the remaining agents are still in progress.

## Sample Logs

`sample_logs/` contains normal logs (`normal.log`, `database_error.log`, `server_crash.log`) and attack logs (`malicious.log`, `malicious2.log`).