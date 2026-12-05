#!/usr/bin/env python3
# Mock for Drobo NAS DroboAccess — CVE-2018-14699 unauthenticated OS command
# injection in GET /DroboAccess/enable_user via the `username` parameter.
#
# Modes (DROBOACCESS_MODE env):
#   vuln    — with enabled=true, the decoded `username` is spliced into a
#             simulated `enable_user '<username>' true` shell line run from the
#             DroboAccess directory: `x';<cmd>'` runs <cmd> (`;`-separated; the
#             trailing `'` pairs with the original closing quote). A tiny shell
#             simulator removes '' pairs, resolves $((a+b)) and honours only
#             three inert commands, all in memory:
#               echo <text> > <name>   -> stores <text> as /DroboAccess/<name>
#               rm -f <name>           -> removes it
#               wget|curl ... http://<url> -> fetches the URL, discards the body
#   blind   — same as vuln, but the working directory is not the served one,
#             so writes are never served and only the wget callback proves it.
#   patched — `username` is validated against [A-Za-z0-9_.-] and never reaches
#             a shell; the endpoint still answers 200 with an error message.
#   soft404 — patched, plus a catch-all that answers 200 for any unknown path
#             and echoes the requested path (feed must not key on reflection).
#
# No subprocess / os.system / exec / eval / disk I/O.
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("DROBOACCESS_MODE", "patched")
EXEC_MODE = MODE in ("vuln", "blind")

FILES = {}  # served path ("/DroboAccess/x.txt") -> content

INDEX = (
    "<html><head><title>DroboAccess</title></head><body>\n"
    "<div id=\"app\">DroboAccess - remote access to your Drobo</div>\n</body></html>\n"
)


def _run_cmd(cmd):
    """Evaluate one substitution-resolved command; returns its stdout."""
    cmd = cmd.strip()
    m = re.match(r"echo\s+(.*?)\s*>\s*(\S+)(.*)$", cmd)
    if m:
        text, dest, rest = m.group(1), m.group(2), m.group(3).strip()
        if MODE == "vuln" and "/" not in dest:
            FILES["/DroboAccess/" + dest] = (text + (" " + rest if rest else "")) + "\n"
        return ""
    if cmd == "echo" or cmd.startswith("echo "):
        return cmd[4:].strip()
    m = re.match(r"rm\s+(?:-f\s+)?(.*)$", cmd)
    if m:
        for dest in m.group(1).split():
            FILES.pop("/DroboAccess/" + dest, None)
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


def run_username(value):
    """Simulate `enable_user '<value>' true`."""
    if "'" not in value:
        return
    line = "'" + value + "' true"
    tail = line.split("'", 2)[2]          # text after the injected closing quote
    tail = tail.replace("''", "")         # empty quote pairs vanish
    if "'" in tail:                        # unbalanced quoting: shell syntax error
        return
    tail = re.sub(r"(^|\s)#.*$", "", tail)  # shell comment ends the line
    tail = re.sub(r"\$\(\(\s*(\d+)\s*\+\s*(\d+)\s*\)\)",
                  lambda m: str(int(m.group(1)) + int(m.group(2))), tail)
    for stmt in tail.split(";"):
        for alt in stmt.split("||"):
            if alt.strip() and _run_cmd(alt):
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
        parts = urlsplit(self.path)
        path = parts.path
        if path in FILES:
            self._send(200, FILES[path], "text/plain")
        elif path in ("/DroboAccess/enable_user", "/DroboAccess/enable_user.php"):
            qs = parse_qs(parts.query)
            user = qs.get("username", [""])[0]
            enabled = qs.get("enabled", [""])[0].lower() == "true"
            if not EXEC_MODE and not re.fullmatch(r"[A-Za-z0-9_.-]+", user):
                self._send(200, "<html><body>Invalid user name</body></html>")
                return
            if EXEC_MODE and enabled:
                run_username(user)
            self._send(200, "<html><body>User enabled sucessfully</body></html>")
        elif path in ("/", "/DroboAccess/", "/DroboAccess/index.php"):
            self._send(200, INDEX)
        elif MODE == "soft404":
            self._send(200, "<html><body>Page %s not found</body></html>" % path)
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
