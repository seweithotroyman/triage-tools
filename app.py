from datetime import datetime, time

# Threat intel sample data
THREAT_INTEL = {
    "malicious_ips": {"203.0.113.10", "198.51.100.22"},
    "whitelist_ips": {"192.168.1.10", "10.0.0.1"},
}

# Known false positive alert signatures
KNOWN_FALSE_POSITIVE_ALERTS = {
    "Port Scan Low Rate",
    "False Antivirus Alert"
}

# Critical assets IP list
CRITICAL_ASSETS = {"10.0.0.5", "10.0.0.10"}

# Risky user list
RISKY_USERS = {"baduser1", "hacker123"}

def is_business_hours(ts: datetime):
    """Check if timestamp is within business hours 09:00 - 18:00"""
    start = time(9, 0, 0)
    end = time(18, 0, 0)
    return start <= ts.time() <= end

def triage_alert(alert: dict):
    """
    Triage alert based on multiple parameters.
    Expected alert keys:
    - severity: str ("Critical", "High", "Medium", "Low")
    - alert_type: str
    - source_ip: str
    - destination_ip: str
    - ip_reputation: str ("malicious", "clean", "unknown")
    - timestamp: str (ISO format)
    - user: str
    - alert_frequency: int
    - known_false_positive: bool
    """
    ts = datetime.fromisoformat(alert.get("timestamp"))
    context = []

    source_ip = alert.get("source_ip")

    # 1. Known false positive check
    if alert.get("known_false_positive", False) or alert.get("alert_type") in KNOWN_FALSE_POSITIVE_ALERTS:
        context.append("Known false positive alert signature")
        return {
            "level": "Low",
            "false_positive": True,
            "reason": "Known false positive alert signature",
            "context": context
        }

    # Whitelist IP check (langsung return kalau whitelist)
    if source_ip in THREAT_INTEL["whitelist_ips"]:
        context.append("Source IP in whitelist")
        return {
            "level": "Low",
            "false_positive": True,
            "reason": "Source IP in whitelist",
            "context": context
        }

    # Check IP reputation by looking up THREAT_INTEL
    if source_ip in THREAT_INTEL["malicious_ips"]:
        ip_rep = "malicious"
    else:
        ip_rep = "clean"  # Asumsikan selain whitelist & malicious ya clean (atau bisa 'unknown' juga)

    # Selanjutnya pake ip_rep dari cek ini, bukan dari alert input
    if ip_rep == "malicious":
        level = "Critical"
        context.append("Source IP flagged malicious by threat intel")
    else:
        level = alert.get("severity", "Medium")

    # 4. Critical asset destination check
    if alert.get("destination_ip") in CRITICAL_ASSETS:
        context.append("Alert targets critical asset")
        if level == "Low":
            level = "Medium"
        elif level == "Medium":
            level = "High"
        elif level == "High":
            level = "Critical"

    # 5. Risky user check
    if alert.get("user") in RISKY_USERS:
        context.append("Alert involves risky user")
        if level == "Low":
            level = "Medium"
        elif level == "Medium":
            level = "High"
        elif level == "High":
            level = "Critical"

    # 6. Alert frequency check
    freq = alert.get("alert_frequency", 1)
    if freq > 5:
        context.append(f"High alert frequency: {freq} times in 1 hour")
        if level == "Low":
            level = "Medium"
        elif level == "Medium":
            level = "High"
        elif level == "High":
            level = "Critical"

    # 7. Outside business hours check
    if not is_business_hours(ts):
        context.append("Alert occurred outside business hours")
        if level == "Low":
            level = "Medium"
        elif level == "Medium":
            level = "High"
        elif level == "High":
            level = "Critical"

    # 8. Low severity + clean IP + low frequency = likely false positive
    if alert.get("severity") == "Low" and ip_rep == "clean" and freq <= 2:
        context.append("Low severity + clean IP + low frequency")
        return {
            "level": "Low",
            "false_positive": True,
            "reason": "Low severity, clean IP, low frequency → likely false positive",
            "context": context
        }

    # Default: alert is valid
    if not context:
        context.append("Alert passed triage rules")

    return {
        "level": level,
        "false_positive": False,
        "reason": "Alert passed triage rules",
        "context": context
    }

# --- Contoh testing alert ---

if __name__ == "__main__":
    alert_example = {
        "severity": "High",
        "alert_type": "Suspicious Login",
        "source_ip": "203.0.113.10",      # malicious IP
        "destination_ip": "10.0.0.5",     # critical asset
        # "ip_reputation": "malicious",
        "timestamp": "2025-08-08T20:15:00",
        "user": "normaluser",
        "alert_frequency": 7,
        "known_false_positive": False
    }

    result = triage_alert(alert_example)
    print("Triage Result:")
    print(f"  Level          : {result['level']}")
    print(f"  False Positive : {result['false_positive']}")
    print(f"  Reason         : {result['reason']}")
    print(f"  Context        :")
    for c in result['context']:
        print(f"    - {c}")
