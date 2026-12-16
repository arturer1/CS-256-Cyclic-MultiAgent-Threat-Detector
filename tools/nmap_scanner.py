"""Scoped, bounded scans with explicit coverage and candidate CVE matches."""
import ipaddress
import os
import time
from datetime import datetime, timezone
import requests

PROFILES = {"quick": "21,22,80,443,3389,8080", "web": "80,443,8080,8443", "full_tcp": "1-65535"}
_SCAN_CACHE = {}
_CVE_CACHE = {}


def validate_target(target):
    try:
        ipaddress.ip_network(target, strict=False)
        return True
    except ValueError:
        return False


def target_allowed(target):
    try:
        network = ipaddress.ip_network(target, strict=False)
        scopes = [ipaddress.ip_network(s.strip(), strict=False) for s in os.getenv("SCAN_ALLOWED_CIDRS", "").split(",") if s.strip()]
        return network.num_addresses <= int(os.getenv("SCAN_MAX_HOSTS", "256")) and any(
            network.version == scope.version and network.subnet_of(scope) for scope in scopes)
    except ValueError:
        return False


def query_nvd_for_cves(service_name, version):
    if not service_name or not version:
        return {"status": "unavailable", "candidates": [], "reason": "Missing product/version"}
    key = (service_name, version)
    if key in _CVE_CACHE:
        return _CVE_CACHE[key]
    try:
        response = requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                                params={"keywordSearch": f"{service_name} {version}", "resultsPerPage": 3}, timeout=5)
        response.raise_for_status()
        candidates = []
        for item in response.json().get("vulnerabilities", []):
            cve = item["cve"]
            candidates.append({"cve_id": cve["id"], "applicability": "unverified_candidate",
                               "descriptions": cve.get("descriptions", []), "metrics": cve.get("metrics", {})})
        result = {"status": "complete", "candidates": candidates}
        _CVE_CACHE[key] = result
        return result
    except (requests.RequestException, ValueError, KeyError) as exc:
        return {"status": "unavailable", "candidates": [], "reason": str(exc)}


def run_nmap_scan(target):
    if not target_allowed(target):
        return {"status": "unavailable", "error": "Target outside SCAN_ALLOWED_CIDRS or exceeds SCAN_MAX_HOSTS", "hosts": {}}
    profile = os.getenv("SCAN_PROFILE", "quick")
    if profile not in PROFILES:
        return {"status": "unavailable", "error": "Unknown scan profile", "hosts": {}}
    key = (str(ipaddress.ip_network(target, strict=False)), profile)
    cached = _SCAN_CACHE.get(key)
    if cached and time.monotonic() - cached[0] < 300:
        import copy
        return copy.deepcopy(cached[1])
    try:
        import nmap
        scanner = nmap.PortScanner()
        scanner.scan(hosts=target, arguments=f"-sV -T4 -p {PROFILES[profile]} --host-timeout 10s --max-retries 1")
        hosts = {}
        observed = datetime.now(timezone.utc).isoformat()
        for host in scanner.all_hosts():
            details = scanner[host]
            services = []
            for proto in details.all_protocols():
                for port, service in details[proto].items():
                    services.append({"port": port, "protocol": proto, "state": service.get("state", "unknown"),
                                     "name": service.get("name", ""), "product": service.get("product", ""),
                                     "version": service.get("version", ""), "cpe": service.get("cpe", "")})
            hosts[host] = {"status": details.state(), "services": services, "observed_at": observed}
        # No response cannot establish clean/closed hosts. Coverage remains partial.
        result = {"status": "partial", "hosts": hosts, "coverage": {"profile": profile, "ports": PROFILES[profile],
                  "target": target, "host_timeout_seconds": 10, "limitations": "Selected TCP ports only; absent hosts may be down, filtered or timed out"}}
        import copy
        _SCAN_CACHE[key] = (time.monotonic(), copy.deepcopy(result))
        return result
    except Exception as exc:
        return {"status": "unavailable", "error": str(exc), "hosts": {}}


def execute_ip_extraction(target):
    if not validate_target(target):
        return {"status": "unavailable", "error": "Invalid IP/CIDR", "hosts": {}}
    result = run_nmap_scan(target)
    for details in result["hosts"].values():
        for service in details["services"]:
            if service["state"] == "open":
                service["vulnerability_lookup"] = query_nvd_for_cves(service["product"], service["version"])
    return result
