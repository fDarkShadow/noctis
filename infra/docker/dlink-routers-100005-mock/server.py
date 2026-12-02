#!/usr/bin/env python3
# Mock for D-Link DIR-600 / DIR-645 family — CVE-2014-100005
# OS command injection in the ping action of POST /diagnostic.php (`dst`).
#
# Modes (DLINKDIAG_MODE env):
#   vuln    — `ping <dst>` is handed to a tiny shell simulator: `;` separates
#             commands, $() and backticks are substituted, and only two inert
#             commands are honoured: `sleep N` (blocks N s, capped at 15) and
#             `wget <http-url>` (fetches the URL, discards the body — the OOB
#             callback; $() in the URL is collapsed first, like a real shell).
#             Output is never echoed into the page (the real CGI is blind).
#   patched — `dst` is only accepted as an IPv4 address; nothing is executed,
#             the reply is immediate.
#   slow    — a "noisy" non-vulnerable host: every request to diagnostic.php
#             takes 6 s regardless of `dst`. Proves the timing branch keys on a
#             delay that scales with the injected argument, not on latency.
#   reflect — a non-vulnerable host that fetches any URL it sees in `dst`
#             verbatim (like a URL-scanning proxy) without shell evaluation:
#             the $() stays in the path, so the OOB token is not rebuilt.
#
# No subprocess / os.system / exec / eval / file I/O.
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("DLINKDIAG_MODE", "patched")

REPORT = '<?xml version="1.0" encoding="utf-8"?>\n<diagnostic><report>OK</report></diagnostic>\n'
INDEX = (
    "<html><head><title>D-LINK SYSTEMS, INC. | WIRELESS ROUTER | HOME</title></head>"
    "<body>DIR-645 login</body></html>\n"
)


def _fetch(url):
    try:
        urllib.request.urlopen(url, timeout=5).read()
    except Exception:
        pass


def _run_cmd(cmd):
    cmd = cmd.strip()
    m = re.fullmatch(r"sleep\s+(\d+)", cmd)
    if m:
        time.sleep(min(int(m.group(1)), 15))
        return ""
    if cmd.startswith("wget "):
        u = re.search(r"http://[^\s']+", cmd)
        if u:
            _fetch(u.group(0))
    return ""


def sh_subst(s):
    """Resolve $() then backticks, innermost first."""
    guard = 0
    while guard < 100:
        m = re.search(r"\$\(([^()]*)\)", s)
        if not m:
            break
        s = s[: m.start()] + _run_cmd(sh_subst(m.group(1))) + s[m.end():]
        guard += 1
    while guard < 200:
        m = re.search(r"`([^`]*)`", s)
        if not m:
            break
        s = s[: m.start()] + _run_cmd(sh_subst(m.group(1))) + s[m.end():]
        guard += 1
    return s


def sh_run(dst):
    """Simulate `ping -c 1 <dst>`: every `;`-chained segment after the ping
    is a command."""
    for segment in ("ping -c 1 " + dst).split(";")[1:]:
        _run_cmd(sh_subst(segment))


class Handler(BaseHTTPRequestHandler):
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

    def do_GET(self):
        if self.path in ("/", "/index.php"):
            self._send(200, INDEX)
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        if self.path.split("?")[0] != "/diagnostic.php":
            self._send(404, "Not found", "text/plain")
            return
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        params = parse_qs(raw, keep_blank_values=True)
        act = params.get("act", [""])[0]
        dst = params.get("dst", [""])[0]

        if act == "ping":
            if MODE == "vuln":
                sh_run(dst)
            elif MODE == "slow":
                time.sleep(6)
            elif MODE == "reflect":
                u = re.search(r"http://[^\s';]+", dst)
                if u:
                    _fetch(u.group(0))
            elif not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", dst):
                self._send(200, REPORT.replace("OK", "Invalid address"), "text/xml")
                return
        self._send(200, REPORT, "text/xml")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
