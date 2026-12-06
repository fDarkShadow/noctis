#!/usr/bin/env python3
# Mock for op5 Monitor / op5 Appliance < 5.5.3 — CVE-2012-0261 / CVE-2012-0262
# OS command injection in POST /license.php (`timestamp`, install action) and
# POST /op5config/welcome (`password`). Both sinks are blind: the command
# output never reaches the page.
#
# Modes (OP5_MODE env):
#   vuln          — both sinks hand their parameter to a tiny shell simulator.
#   vuln_license  — only /license.php is vulnerable (welcome is fixed).
#   vuln_welcome  — only /op5config/welcome is vulnerable (license.php fixed).
#   patched       — both endpoints exist but nothing is executed; immediate reply.
#   slow          — non-vulnerable but every POST to either endpoint takes 6 s
#                   regardless of the input (proves the timing branch needs a
#                   delay that scales with the injected argument).
#   tarpit        — non-vulnerable host that answers the first POST to each
#                   endpoint at once and delays every later one by a constant
#                   6 s (throttle / WAF tarpit): the control is fast but the
#                   delay does not scale with the injected sleep.
#   vuln_license_late — only /license.php is vulnerable, and its curl/wget
#                   callback reaches the OOB server ~22 s late (after the
#                   feed's 20 s wait): the late hit must not be credited to
#                   CVE-2012-0262.
#   reflect       — non-vulnerable host that fetches every http:// URL it sees
#                   in the parameter verbatim (URL-scanning proxy), without shell
#                   evaluation: the $() stays in the path, the OOB token is not
#                   rebuilt.
#
# Shell simulator: backtick and $() substitutions are resolved innermost first;
# inside, `;`, `||`, `&&`, `|` separate commands, and only three inert commands
# are honoured: `sleep N` (blocks N s, capped at 15), `curl ... <url>` and
# `wget ... <url>` (fetch the URL and discard the body). `a || b` runs b only
# when a "failed" (the simulator never fails curl, so wget is not run).
# No subprocess / os.system / exec / eval / file I/O.
import os
import re
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("OP5_MODE", "patched")
LICENSE_VULN = MODE in ("vuln", "vuln_license", "vuln_license_late")
LATE = MODE == "vuln_license_late"
_seen = set()
_seen_lock = threading.Lock()
WELCOME_VULN = MODE in ("vuln", "vuln_welcome")

INDEX = ("<html><head><title>op5 Portal</title></head>"
         "<body><h1>op5 Monitor</h1><a href=\"/monitor/\">op5 Monitor</a></body></html>\n")
LICENSE_PAGE = ("<html><head><title>op5 Portal - License</title></head>"
                "<body><p>License installation failed: invalid license file.</p></body></html>\n")
WELCOME_PAGE = ("<html><head><title>op5 Appliance configuration</title></head>"
                "<body><p>Wrong password.</p></body></html>\n")


def _fetch(url):
    if LATE:
        threading.Thread(target=_fetch_now, args=(url, 22), daemon=True).start()
        return
    _fetch_now(url)


def _fetch_now(url, delay=0):
    time.sleep(delay)
    try:
        urllib.request.urlopen(url, timeout=5).read()
    except Exception:
        pass


def _run_cmd(cmd):
    """Run one simple command; return True on success."""
    cmd = cmd.strip()
    m = re.fullmatch(r"sleep\s+(\d+)", cmd)
    if m:
        time.sleep(min(int(m.group(1)), 15))
        return True
    if cmd.startswith(("curl ", "wget ")):
        u = re.search(r"http://[^\s'`]+", cmd)
        if u:
            _fetch(u.group(0))
            return True
        return False
    return False


def _run_list(line):
    """`a || b`, `a && b`, `a ; b`, `a | b` — left to right."""
    tokens = re.split(r"(\|\||&&|;|\|)", line)
    ok = _run_cmd(tokens[0])
    i = 1
    while i < len(tokens) - 1:
        op, cmd = tokens[i], tokens[i + 1]
        if op == "||":
            if not ok:
                ok = _run_cmd(cmd)
        elif op == "&&":
            if ok:
                ok = _run_cmd(cmd)
        else:
            ok = _run_cmd(cmd)
        i += 2
    return ""


def sh_subst(s):
    """Resolve $() then backticks, innermost first (command output is empty)."""
    guard = 0
    while guard < 100:
        m = re.search(r"\$\(([^()]*)\)", s)
        if not m:
            break
        s = s[: m.start()] + _run_list(m.group(1)) + s[m.end():]
        guard += 1
    while guard < 200:
        m = re.search(r"`([^`]*)`", s)
        if not m:
            break
        s = s[: m.start()] + _run_list(sh_subst(m.group(1))) + s[m.end():]
        guard += 1
    return s


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _params(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        return parse_qs(raw, keep_blank_values=True)

    def _untrusted(self, value, vulnerable):
        if vulnerable:
            sh_subst(value)
        elif MODE == "slow":
            time.sleep(6)
        elif MODE == "tarpit":
            with _seen_lock:
                first = self.path not in _seen
                _seen.add(self.path)
            if not first:
                time.sleep(6)
        elif MODE == "reflect":
            for u in re.findall(r"http://[^\s'`|;]+", value):
                _fetch(u)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/", "/index.php"):
            self._send(200, INDEX)
        elif path == "/license.php":
            self._send(200, LICENSE_PAGE)
        elif path == "/op5config/welcome":
            self._send(200, WELCOME_PAGE)
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        path = self.path.split("?")[0]
        if path == "/license.php":
            p = self._params()
            if p.get("action", [""])[0] == "install":
                # vulnerable: `... --timestamp=<timestamp>` built into a shell line
                # fixed: timestamp must be all digits, nothing is executed
                ts = p.get("timestamp", [""])[0]
                if LICENSE_VULN or not ts.isdigit():
                    self._untrusted(ts, LICENSE_VULN)
            self._send(200, LICENSE_PAGE)
        elif path == "/op5config/welcome":
            p = self._params()
            self._untrusted(p.get("password", [""])[0], WELCOME_VULN)
            self._send(200, WELCOME_PAGE)
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
