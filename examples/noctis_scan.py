#!/usr/bin/env python3
"""Send an nmap scan (or a list of services) to a running noctis and print the findings.

    nmap -sV -oX scan.xml 192.168.1.10
    python3 noctis_scan.py scan.xml

    python3 noctis_scan.py --target 192.168.1.10:80/http --target 192.168.1.10:6379/redis

Only the Python standard library is needed. Scan only hosts you are allowed to test.
"""
import argparse
import json
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

# nmap names that feeds know under another name.
ALIASES = {"http-proxy": "http", "http-alt": "http", "https-alt": "https"}
SEVERITIES = ["critical", "high", "medium", "low", "info"]


def clean(text):
    """Drop control characters: part of a finding can come from the scanned host."""
    return "".join(c for c in str(text) if c.isprintable())


def hosts_from_nmap(path):
    """Return {host: [service, ...]} for the open ports of an `nmap -sV -oX` report."""
    hosts = {}
    try:
        report = ET.parse(path).getroot()
    except (OSError, ET.ParseError) as error:
        sys.exit(f"cannot read the nmap XML report {path}: {error}")
    for host in report.iter("host"):
        name = host.find("hostnames/hostname[@type='user']")
        address = next(
            (a for a in host.findall("address") if a.get("addrtype") != "mac"), None
        )
        if name is not None:
            target = name.get("name")
        elif address is not None:
            target = address.get("addr")
        else:
            continue
        for port in host.iter("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            label = service.get("name", "unknown") if service is not None else "unknown"
            if service is not None and service.get("tunnel") == "ssl" and label == "http":
                label = "https"
            hosts.setdefault(target, []).append(
                {
                    "port": int(port.get("portid")),
                    "service": ALIASES.get(label, label),
                    "protocol": port.get("protocol", "tcp"),
                }
            )
    return hosts


def hosts_from_targets(targets):
    """Return {host: [service, ...]} from HOST:PORT/SERVICE arguments."""
    hosts = {}
    for target in targets:
        try:
            address, service = target.rsplit("/", 1)
            host, port = address.rsplit(":", 1)
            entry = {"port": int(port), "service": service, "protocol": "tcp"}
        except ValueError:
            sys.exit(f"bad target {target!r}: expected HOST:PORT/SERVICE")
        hosts.setdefault(host.strip("[]"), []).append(entry)
    return hosts


def call(url, body=None):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data, {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        sys.exit(f"noctis answered {error.code}: {clean(error.read().decode(errors='replace'))}")
    except urllib.error.URLError as error:
        sys.exit(f"cannot reach noctis at {url}: {error.reason}")


def wait_for_daemon(api, seconds=60):
    for _ in range(seconds):
        try:
            urllib.request.urlopen(f"{api}/health", timeout=2)
            return
        except OSError:
            time.sleep(1)
    sys.exit(f"no noctis daemon at {api} (start one with: noctis serve)")


def scan(api, host, services, tests, concurrency):
    created = call(
        f"{api}/scans",
        {"host": host, "services": services, "tests": [tests], "concurrency": concurrency},
    )
    while True:
        state = call(f"{api}/scans/{created['id']}")
        if state["status"] not in ("pending", "running"):
            break
        time.sleep(1)
    if state["status"] != "completed":
        sys.exit(f"scan of {host} {state['status']}: {clean(state.get('error', ''))}")
    state["findings"] = call(f"{api}/scans/{created['id']}/findings")
    return state


def print_report(state, min_qod):
    findings = [f for f in state["findings"] if f["qod"] >= min_qod]
    findings.sort(key=lambda f: (SEVERITIES.index(f["severity"].lower()), -f["qod"], f["title"]))
    print(f"\n{clean(state['target'])}: {len(findings)} findings ({state['progress']['total']} tests run)\n")
    if findings:
        print(f"{'SEVERITY':<9} {'QOD':>3}  {'TARGET':<22} FINDING")
    for f in findings:
        print(
            f"{f['severity'].lower():<9} {f['qod']:>3}  "
            f"{clean(f['target']):<22} {clean(f['title'])}"
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("nmap_xml", nargs="?", help="report written by nmap -sV -oX")
    parser.add_argument("--target", action="append", default=[], metavar="HOST:PORT/SERVICE")
    parser.add_argument("--api", default="http://127.0.0.1:8080", help="noctis daemon (default: %(default)s)")
    parser.add_argument("--tests", default="vulnerabilities/", help="feeds to run (default: all)")
    parser.add_argument("--concurrency", type=int, default=5)
    parser.add_argument("--min-qod", type=int, default=0, help="only print findings at or above this QoD")
    parser.add_argument("--json", action="store_true", help="print the full findings as JSON")
    args = parser.parse_args()

    if bool(args.nmap_xml) == bool(args.target):
        parser.error("give either an nmap XML report or --target")
    hosts = hosts_from_nmap(args.nmap_xml) if args.nmap_xml else hosts_from_targets(args.target)
    if not hosts:
        sys.exit("no open port to scan")

    api = args.api.rstrip("/")
    wait_for_daemon(api)
    states = [scan(api, host, services, args.tests, args.concurrency) for host, services in hosts.items()]
    if args.json:
        print(json.dumps([f for s in states for f in s["findings"]], indent=2))
        return
    for state in states:
        print_report(state, args.min_qod)
    print("\nQoD: 75 and above, the flaw was observed; 70 and below, a version or banner was read.")


if __name__ == "__main__":
    main()
