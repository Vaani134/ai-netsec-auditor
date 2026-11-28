from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

DATA_DIR = BASE_DIR / "data"
RULES_PATH = DATA_DIR / "rules" / "security_rules.json"
MODELS_DIR = BASE_DIR / "models"
LOGS_DIR = BASE_DIR / "logs"
REPORTS_DIR = BASE_DIR / "reports"
AUDIT_LOG_FILE = LOGS_DIR / "audit_trail.jsonl"

# Safety constraints
MAX_SUBNET_PREFIX = 24          # Reject anything broader than /24 (max 256 hosts)
MAX_SCAN_RATE = 100             # Max packets per second for Nmap
ALLOWED_NMAP_FLAGS = {"-sT", "-sV", "--version-intensity", "-T3", "--max-rate"}
BLOCKED_SCRIPT_KEYWORDS = {"exploit", "brute", "dos", "intrusive", "vuln"}

# Hybrid Risk Scoring Weights (when both Scan + Traffic data exist)
WEIGHT_RULE = 0.50
WEIGHT_ML_RISK = 0.30
WEIGHT_ANOMALY = 0.20

# Risk class to numeric score mapping
RISK_CLASS_SCORES = {
    0: 10.0,   # Low
    1: 40.0,   # Medium
    2: 75.0,   # High
    3: 100.0,  # Critical
}