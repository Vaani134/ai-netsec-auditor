import ipaddress
import json
import uuid
from datetime import datetime, timezone
from core.config import AUDIT_LOG_FILE, BLOCKED_SCRIPT_KEYWORDS, MAX_SUBNET_PREFIX

# In-memory store of valid session tokens
_ACTIVE_TOKENS: dict[str, dict] = {}


def validate_target_scope(target: str, allow_public: bool = False) -> tuple[bool, str]:
    """Validate that the target is a valid IP/CIDR within permitted private ranges."""
    target = target.strip()
    if not target:
        return False, "Target cannot be empty."

    try:
        network = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return False, f"Invalid IP address or CIDR notation: '{target}'"

    if network.prefixlen < MAX_SUBNET_PREFIX:
        return False, f"Subnet /{network.prefixlen} is too broad. Maximum allowed is /{MAX_SUBNET_PREFIX}."

    if not allow_public and not (network.is_private or network.is_loopback):
        return False, f"Public IP range '{target}' is blocked. Only RFC 1918 private or loopback ranges are permitted."

    return True, str(network)


def sanitize_nmap_args(args: str) -> str:
    """Block dangerous or exploitative Nmap flags."""
    lower_args = args.lower()
    for blocked in BLOCKED_SCRIPT_KEYWORDS:
        if blocked in lower_args:
            raise ValueError(f"Blocked Nmap argument detected: '{blocked}' is not permitted.")
    if "-t4" in lower_args or "-t5" in lower_args:
        raise ValueError("Aggressive timing templates (-T4/-T5) are blocked. Use -T3 or lower.")
    return args


def log_authorised_scan(operator: str, target: str, reason: str) -> str:
    """Record written/confirmed authorisation and issue a session token."""
    is_valid, msg = validate_target_scope(target)
    if not is_valid:
        raise ValueError(msg)

    token = str(uuid.uuid4())
    entry = {
        "token": token,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "operator": operator.strip() or "Unknown",
        "target": msg,
        "reason": reason.strip() or "Authorised M.Tech lab audit",
    }

    AUDIT_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(AUDIT_LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")

    _ACTIVE_TOKENS[token] = entry
    return token


def verify_auth_token(token: str | None, target: str) -> bool:
    """Verify that a scan request has a valid authorisation token for the target."""
    if not token or token not in _ACTIVE_TOKENS:
        return False
    is_valid, norm_target = validate_target_scope(target)
    return is_valid and _ACTIVE_TOKENS[token]["target"] == norm_target  