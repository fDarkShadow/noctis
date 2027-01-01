#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.9"
# dependencies = ["click>=8.1", "rich>=13"]
# ///
"""Send an nmap scan (or a list of services) to a running noctis and show the findings.

The summary at the end gives the run time and what the noctis daemon used meanwhile.
"""
import http.client
import json
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

import click
from rich import box
from rich.console import Console
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table
from rich.text import Text

# nmap names that feeds know under another name.
ALIASES = {"http-proxy": "http", "http-alt": "http", "https-alt": "https"}
# Most severe first.
SEVERITIES = {"critical": "bold white on red", "high": "bold red", "medium": "yellow", "low": "blue", "info": "dim"}

# Tables and JSON go to stdout, progress and errors to stderr.
out = Console()
err = Console(stderr=True)


def clean(text):
    """Drop control characters: part of a finding can come from the scanned host."""
    return "".join(c for c in str(text) if c.isprintable())


def hosts_from_nmap(path):
    """Return {host: [service, ...]} for the open ports of an `nmap -sV -oX` report."""
    try:
        report = ET.parse(path).getroot()
    except (OSError, ET.ParseError) as error:
        raise click.ClickException(f"cannot read the nmap XML report {path}: {error}")
    hosts = {}
    for host in report.iter("host"):
        name = host.find("hostnames/hostname[@type='user']")
        address = next((a for a in host.findall("address") if a.get("addrtype") != "mac"), None)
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
            raise click.BadParameter(f"{target!r}: expected HOST:PORT/SERVICE", param_hint="--target")
        hosts.setdefault(host.strip("[]"), []).append(entry)
    return hosts


def call(url, body=None):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data, {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        detail = clean(error.read().decode(errors="replace"))
        raise click.ClickException(f"noctis answered {error.code}: {detail}")
    except urllib.error.URLError as error:
        raise click.ClickException(f"cannot reach noctis at {url}: {error.reason}")


def wait_for_daemon(api, seconds=60):
    with err.status("Waiting for noctis..."):
        for _ in range(seconds):
            try:
                urllib.request.urlopen(f"{api}/health", timeout=2)
                return
            except OSError:
                time.sleep(1)
    raise click.ClickException(f"no noctis daemon at {api} (start one with: noctis serve)")


def read_stats(api):
    """Resource counters of the noctis process; None when the daemon has no GET /stats."""
    try:
        with urllib.request.urlopen(f"{api}/stats", timeout=5) as response:
            return json.load(response)
    except (OSError, ValueError, http.client.HTTPException):
        return None


def scan(api, host, services, options, progress, samples):
    """Run one scan, moving its progress bar, and return its final state with findings."""
    task = progress.add_task(clean(host), total=None, found=0)
    created = call(f"{api}/scans", {"host": host, "services": services, **options})
    url = f"{api}/scans/{created['id']}"
    try:
        while True:
            state = call(url)
            samples.append(read_stats(api))
            total = state["progress"]["total"] or None
            progress.update(task, total=total, completed=state["progress"]["completed"], found=state["findings_count"])
            if state["status"] not in ("pending", "running"):
                break
            time.sleep(0.5)
    except KeyboardInterrupt:
        urllib.request.urlopen(urllib.request.Request(url, method="DELETE"), timeout=5)
        raise
    if state["status"] != "completed":
        raise click.ClickException(f"scan of {clean(host)} {state['status']}: {clean(state.get('error', ''))}")
    state["findings"] = call(f"{url}/findings")
    return state


def print_report(state, findings):
    title = Text.assemble((clean(state["target"]), "bold"), f"  {len(findings)} finding{'' if len(findings) == 1 else 's'}")
    title.append(f"  ({state['progress']['total']:,} tests run)", style="dim")
    out.print()
    out.print(title)
    if not findings:
        return
    table = Table(box=box.SIMPLE_HEAD, header_style="bold", pad_edge=False)
    table.add_column("Severity", no_wrap=True)
    table.add_column("QoD", justify="right", no_wrap=True)
    table.add_column("Target", no_wrap=True)
    table.add_column("Finding", overflow="fold")
    for f in findings:
        severity = f["severity"].lower()
        # Text objects: rich markup in a scanned host's answer is never interpreted.
        table.add_row(
            Text(severity, style=SEVERITIES.get(severity, "")),
            Text(str(f["qod"]), style="bold green" if f["qod"] >= 75 else "dim"),
            Text(clean(f["target"])),
            Text(clean(f["title"])),
        )
    out.print(table)


def size(count):
    for unit in ("B", "KiB", "MiB"):
        if count < 1024:
            return f"{count:.0f} {unit}" if unit == "B" else f"{count:.1f} {unit}"
        count /= 1024
    return f"{count:.1f} GiB"


def kpis(elapsed, tests, samples):
    """Return [(name, value)] for the run; samples are the daemon counters read along it."""
    rows = [("Time", f"{elapsed:.1f} s"), ("Tests", f"{tests:,} ({tests / elapsed:,.0f}/s)")]
    samples = [s for s in samples if s]
    if len(samples) < 2:
        return rows
    first, last = samples[0], samples[-1]

    def used(key):
        return None if first.get(key) is None or last.get(key) is None else max(last[key] - first[key], 0)

    cpu = used("cpu_seconds")
    if cpu is not None:
        rows.append(("CPU", f"{cpu:.1f} s ({cpu / elapsed:.2f} cores on average)"))
    memory = [s["memory_bytes"] for s in samples if s.get("memory_bytes") is not None]
    if memory:
        peak = max(memory)
        # The process-wide high-water mark is exact for this run only if the run raised it.
        if (used("peak_memory_bytes") or 0) > 0:
            peak = max(peak, last["peak_memory_bytes"])
        rows.append(("RAM", f"{size(peak)} peak ({size(memory[0])} before the scan)"))
    for name, keys, words in (
        ("Network", ("net_rx_bytes", "net_tx_bytes"), ("received", "sent")),
        ("Disk", ("disk_read_bytes", "disk_write_bytes"), ("read", "written")),
    ):
        values = [used(k) for k in keys]
        if None not in values:
            rows.append((name, ", ".join(f"{size(v)} {w}" for v, w in zip(values, words))))
    return rows


def print_kpis(console, rows, has_usage):
    table = Table(box=None, show_header=False, pad_edge=False)
    table.add_column(style="bold")
    table.add_column()
    for row in rows:
        table.add_row(*row)
    console.print()
    console.print(table)
    if has_usage:
        note = "Usage of the whole noctis process. Network: all traffic of its host or container, loopback excluded."
    else:
        note = "No CPU, RAM or I/O figures: this noctis daemon does not report them (GET /stats)."
    console.print(note, style="dim")


def rank(finding):
    order = list(SEVERITIES)
    severity = finding["severity"].lower()
    return (order.index(severity) if severity in order else len(order), -finding["qod"], finding["title"])


@click.command(context_settings={"help_option_names": ["-h", "--help"], "show_default": True})
@click.argument("nmap_xml", required=False, type=click.Path(exists=True, dir_okay=False))
@click.option("-t", "--target", "targets", multiple=True, metavar="HOST:PORT/SERVICE", help="Service to scan; repeatable.")
@click.option("--api", default="http://127.0.0.1:8080", envvar="NOCTIS_API", help="noctis daemon.")
@click.option("--tests", default="vulnerabilities/", help="Feeds to run.")
@click.option("-c", "--concurrency", default=20, type=click.IntRange(1, 100), help="Tests run in parallel.")
@click.option("--skip-absent-apps", is_flag=True, help="Run the detectors first and skip the tests of what is not found: much faster, misses a well hidden application.")
@click.option("--min-qod", default=0, type=click.IntRange(0, 100), help="Hide findings below this QoD.")
@click.option("--min-severity", default="info", type=click.Choice(list(SEVERITIES)), help="Hide findings below this severity.")
@click.option("--json", "as_json", is_flag=True, help="Print the findings as JSON.")
@click.option("--fail-on", type=click.Choice(list(SEVERITIES)), help="Exit with code 3 on a finding of this severity or worse (for CI).")
def main(nmap_xml, targets, api, tests, concurrency, skip_absent_apps, min_qod, min_severity, as_json, fail_on):
    """Scan with noctis the open ports of an nmap report, or the services given with --target.

    \b
      nmap -sV -oX scan.xml 192.168.1.10
      uv run noctis_scan.py scan.xml
      uv run noctis_scan.py -t 192.168.1.10:80/http -t 192.168.1.10:6379/redis

    Scan only hosts you are allowed to test.
    """
    if bool(nmap_xml) == bool(targets):
        raise click.UsageError("give either an nmap XML report or --target")
    hosts = hosts_from_nmap(nmap_xml) if nmap_xml else hosts_from_targets(targets)
    if not hosts:
        raise click.ClickException("no open port to scan")

    api = api.rstrip("/")
    wait_for_daemon(api)
    options = {"tests": [tests], "concurrency": concurrency, "detectors": ["detectors/"] if skip_absent_apps else []}
    columns = (
        SpinnerColumn(),
        TextColumn("{task.description}", markup=False),
        BarColumn(),
        MofNCompleteColumn(),
        TextColumn("tests, {task.fields[found]} findings"),
        TimeElapsedColumn(),
    )
    samples = [read_stats(api)]
    started = time.monotonic()
    try:
        with Progress(*columns, console=err, transient=True) as progress:
            states = [scan(api, host, services, options, progress, samples) for host, services in hosts.items()]
        elapsed = time.monotonic() - started
        samples.append(read_stats(api))
    except KeyboardInterrupt:
        err.print("Scan cancelled.")
        sys.exit(130)

    def shown(findings, severity):
        limit = list(SEVERITIES).index(severity)
        return sorted((f for f in findings if f["qod"] >= min_qod and rank(f)[0] <= limit), key=rank)

    if as_json:
        click.echo(json.dumps([f for s in states for f in shown(s["findings"], min_severity)], indent=2))
    else:
        for state in states:
            print_report(state, shown(state["findings"], min_severity))
        out.print("\nQoD 75 and above: the flaw was observed. 70 and below: a version or banner was read.", style="dim")
    # With --json, stdout carries the findings only.
    rows = kpis(elapsed, sum(s["progress"]["total"] for s in states), samples)
    print_kpis(err if as_json else out, rows, len(rows) > 2)
    if fail_on and any(shown(s["findings"], fail_on) for s in states):
        sys.exit(3)


if __name__ == "__main__":
    main()
