from agents.log_agent import analyze_logs

with open("sample_logs/normal.log", "r") as file:
    logs = file.read()
    print("INPUT LOGS:\n", logs)

try:
    result = analyze_logs(logs)
    print("\n===== AEGISOPS LOG ANALYSIS =====")
    print(result.model_dump())

except (ValueError, RuntimeError) as error:
    print("Error:", error)