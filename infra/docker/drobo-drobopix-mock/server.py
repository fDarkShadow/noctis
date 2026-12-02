#!/usr/bin/env python3
# Mock for Drobo NAS DroboPix — CVE-2018-14706 unauthenticated OS command
# injection in POST /DroboPix/api/drobopix/demo via the JSON `enabled` field
# (plus CVE-2018-14702 / CVE-2018-14707 of the same advisory).
#
# Modes (DROBOPIX_MODE env):
#   vuln    — the decoded `enabled` value is spliced into a simulated
#             `... '<enabled>' ...` shell line: `false';<cmd> #` runs <cmd>
#             (`;`-separated, up to the `#` comment). A tiny shell simulator
#             resolves $((a+b)) arithmetic and $() / backticks and honours only
#             three inert commands, all in memory:
#               echo <text> > <webroot>/<name>  -> stores <text> as /DroboPix/<name>
#               rm -f <webroot>/<name>          -> removes it
#               wget|curl ... http://<url>      -> fetches the URL, discards
#                                                  the body (OOB callback)
#             <webroot> = /mnt/DroboFS/Shares/DroboApps/DroboPix/www/
#   blind   — same as vuln, but the DroboPix web root is elsewhere, so writes
#             are never served and only the wget callback proves it.
#   patched — `enabled` is validated as a boolean and never reaches a shell;
#             the endpoint still answers 200 (as the NASL expects), unknown
#             paths 404.
#   soft404 — patched, plus a catch-all that answers 200 for any unknown path
#             and echoes the requested path. Proves the feed does not key on a
#             reflected file name.
#
# No subprocess / os.system / exec / eval / disk I/O.
import json
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("DROBOPIX_MODE", "patched")
EXEC_MODE = MODE in ("vuln", "blind")
REAL_WEBROOT = "/mnt/DroboFS/Shares/DroboApps/DroboPix/www/"
# In blind mode the served web root differs, so writes land outside it.
WEBROOT = REAL_WEBROOT if MODE == "vuln" else "/var/www/DroboPix/"

FILES = {}  # served path ("/DroboPix/x.txt") -> content

INDEX = (
    "<html><head><title>DroboPix</title></head><body>\n"
    "<div id=\"app\">DroboPix - Drobo photo sync</div>\n</body></html>\n"
)


def _run_cmd(cmd):
    """Evaluate one substitution-resolved command; returns its stdout."""
    cmd = cmd.strip()
    m = re.match(r"echo\s+(.*?)\s*>\s*(\S+)$", cmd)
    if m:
        text, dest = m.group(1), m.group(2)
        if dest.startswith(WEBROOT) and "/" not in dest[len(WEBROOT):]:
            FILES["/DroboPix/" + dest[len(WEBROOT):]] = text + "\n"
        return ""
    if cmd == "echo" or cmd.startswith("echo "):
        return cmd[4:].strip()
    m = re.match(r"rm\s+(?:-f\s+)?(\S+)$", cmd)
    if m:
        dest = m.group(1)
        if dest.startswith(WEBROOT):
            FILES.pop("/DroboPix/" + dest[len(WEBROOT):], None)
        return ""
    if cmd.startswith("wget ") or cmd.startswith("curl "):
        u = re.search(r"http://\S+", cmd)
        if u:
            try:
                urllib.request.urlopen(u.group(0), timeout=5).read()
                return "ok"
            except Exception:
                pass
    return ""


def sh_subst(s):
    """Resolve $((a+b)), then $() and backticks, innermost first."""
    s = re.sub(r"\$\(\(\s*(\d+)\s*\+\s*(\d+)\s*\)\)",
               lambda m: str(int(m.group(1)) + int(m.group(2))), s)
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


def run_enabled(value):
    """Simulate `... '<value>' ...`: text after the first `'` and before `#`
    runs as `;`-separated commands; `a || b` runs b only when a printed nothing."""
    if "'" not in value:
        return
    tail = value.split("'", 1)[1].split("#", 1)[0]
    for stmt in tail.split(";"):
        for alt in stmt.split("||"):
            if alt.strip() and _run_cmd(sh_subst(alt)):
                break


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
        path = urlsplit(self.path).path
        if path in FILES:
            self._send(200, FILES[path], "text/plain")
        elif path in ("/", "/DroboPix/", "/DroboPix/index.html"):
            self._send(200, INDEX)
        elif MODE == "soft404":
            self._send(200, "<html><body>Page %s not found</body></html>" % path)
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        path = urlsplit(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if path != "/DroboPix/api/drobopix/demo":
            self.do_GET()
            return
        try:
            enabled = str(json.loads(raw.decode("utf-8", "replace")).get("enabled", ""))
        except (ValueError, AttributeError):
            enabled = ""
        if EXEC_MODE and enabled:
            run_enabled(enabled)
        self._send(200, json.dumps({"status": "ok"}), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
