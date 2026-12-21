
from agents.log_agent import analyze_logs

# Read sample server logs
with open("sample_logs/database_error.log", "r") as file:
    logs = file.read()

# Analyse logs
result = analyze_logs(logs)

print("\n===== AEGISOPS LOG ANALYSIS =====")
print(result.model_dump())


