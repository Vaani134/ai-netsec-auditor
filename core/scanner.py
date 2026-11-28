import nmap
from core.config import MAX_SCAN_RATE
from core.scope_guard import sanitize_nmap_args, verify_auth_token


def run_service_scan(
    target: str,
    auth_token: str,
    ports: str = "1-1024",
    max_rate: int = MAX_SCAN_RATE,
) -> dict:
    """Run a safe, unprivileged, rate-limited Nmap TCP connect + version scan."""
    if not verify_auth_token(auth_token, target):
        raise PermissionError("Unauthorised scan blocked. Valid scope authorisation token required.")

    rate = min(max_rate, MAX_SCAN_RATE)
    arguments = sanitize_nmap_args(f"-sT -sV --version-intensity 5 -T3 --max-rate {rate}")

    nm = nmap.PortScanner()
    return nm.scan(hosts=target, ports=ports, arguments=arguments)


def parse_nmap_results(raw_scan: dict) -> list[dict]:
    """Normalise python-nmap scan dictionary into a flat list of discovered services."""
    services: list[dict] = []
    scan_data = raw_scan.get("scan", {})

    for ip, host_info in scan_data.items():
        hostnames = host_info.get("hostnames", [])
        hostname = hostnames[0].get("name", "") if hostnames else ""

        for proto in ("tcp", "udp"):
            ports_dict = host_info.get(proto, {})
            for port, details in ports_dict.items():
                if details.get("state") != "open":
                    continue
                services.append(
                    {
                        "ip": ip,
                        "hostname": hostname,
                        "port": int(port),
                        "protocol": proto,
                        "state": details.get("state", ""),
                        "service": details.get("name", "unknown"),
                        "product": details.get("product", ""),
                        "version": details.get("version", ""),
                        "banner": f"{details.get('product', '')} {details.get('version', '')}".strip(),
                    }
                )
    return services