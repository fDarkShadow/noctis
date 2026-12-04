#!/usr/bin/env python3
"""Mock for CVE-2024-12847 — NETGEAR DGN1000 / DGN2200v1 setup.cgi unauthenticated
command execution.

vuln:     /setup.cgi?...&todo=syscmd&cmd=<cmd>... answers without credentials as soon
          as `currentsetting.htm` appears in the query (the auth bypass) and prints the
          output of <cmd> in the page. The shell is emulated (no real command runs):
          `;`-separated `echo` commands whose argument may hold `expr A + B` in
          backticks and/or `$((A+B))`, both evaluated as integer sums.
vuln_msh: same, but like old BusyBox msh: a line holding `$((...))` is rejected as a
          syntax error (no output), only the `expr` form yields the sum.
vuln_noexpr: same as vuln, but minimal BusyBox without the expr applet: only the
          `$((...))` form yields the sum — exercises the feed's second request.
patched:  firmware 1.1.00.48 — setup.cgi sits behind HTTP Basic auth whatever the
          query (401 with the DGN1000 realm), so the TN is the same path, no output.
Every other path answers 401 with the realm, like the real web UI.
"""
import os
import re
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("NETGEAR_DGN_MODE", "patched")
VULN_MODE = MODE in ("vuln", "vuln_msh", "vuln_noexpr")
HAS_ARITH = MODE in ("vuln", "vuln_noexpr")
HAS_EXPR = MODE in ("vuln", "vuln_msh")

UNAUTHORIZED = "<html><head><title>401 Unauthorized</title></head><body><h1>401 Unauthorized</h1></body></html>\n"
EXPR_RE = re.compile(r"`expr\s+(\d+)\s*\+\s*(\d+)`")
ARITH_RE = re.compile(r"\$\(\((\d+)\s*\+\s*(\d+)\)\)")


def fake_shell(cmd):
    """Emulate `echo` only; anything else prints a BusyBox-like 'not found'."""
    if not HAS_ARITH and "$((" in cmd:
        return "sh: syntax error: bad substitution\n"
    out = []
    for part in cmd.split(";"):
        part = part.strip()
        if not part:
            continue
        if part.startswith("echo ") or part == "echo":
            arg = part[5:]
            if HAS_EXPR:
                arg = EXPR_RE.sub(lambda m: str(int(m.group(1)) + int(m.group(2))), arg)
            else:
                arg = EXPR_RE.sub("", arg)  # "sh: expr: not found" goes to stderr
            if HAS_ARITH:
                arg = ARITH_RE.sub(lambda m: str(int(m.group(1)) + int(m.group(2))), arg)
            out.append(arg)
        else:
            out.append("sh: %s: not found" % part.split()[0])
    return "\n".join(out) + "\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _unauthorized(self):
        self._send(401, UNAUTHORIZED,
                   extra=[("WWW-Authenticate", 'Basic realm="NETGEAR DGN1000"')])

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if VULN_MODE and path == "/setup.cgi" and "currentsetting.htm" in query:
            q = parse_qs(query, keep_blank_values=True)
            if q.get("todo", [""])[0] == "syscmd":
                output = fake_shell(q.get("cmd", [""])[0])
                page = ("<html><head><title>NETGEAR Router</title></head><body>\n"
                        "<textarea name=\"syscmd_result\" rows=\"20\" cols=\"80\">"
                        + escape(output, quote=False) + "</textarea>\n</body></html>\n")
                self._send(200, page)
                return
            self._send(200, "<html><body>NETGEAR Router</body></html>\n")
            return
        self._unauthorized()

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
