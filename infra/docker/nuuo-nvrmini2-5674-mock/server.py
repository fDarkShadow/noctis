#!/usr/bin/env python3
# NUUO NVRmini 2 CVE-2016-5674 mock — unauthenticated command injection in the
# hidden __debugging_center_utils___.php page (`log` parameter).
# INERT: the "vulnerable" mode is a PURE STRING SIMULATION of a POSIX shell
# running `;echo <arg>` and collapsing an empty command substitution `$()`.
# There is NO subprocess / os.system / exec / eval / file I/O of any kind.
# The patched mode still serves the Debugging Center page and reflects the
# `log` value (HTML-escaped) without executing it, so the TN proves the feed
# does not fire on mere reflection.
import html
import os
import re
from urllib.parse import urlparse, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("NUUO_5674_MODE", "patched") == "vuln"

PAGE = (
    "<html><head><title>Debugging Center</title></head><body>"
    "<h2>Debugging Center</h2><pre>{out}</pre></body></html>"
)


def simulate_echo(arg):
    """Pure string model of `echo <arg>` under a shell: empty command
    substitutions `$()` / `` `` `` collapse to nothing. Never executes."""
    return arg.replace("$()", "").replace("``", "")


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
        parsed = urlparse(self.path)
        if parsed.path != "/__debugging_center_utils___.php":
            self._send(404, "Not found", "text/plain")
            return
        log = parse_qs(parsed.query).get("log", [""])[0]
        if VULN_MODE:
            # Vulnerable firmware: `cat /var/log/<log>` style command line —
            # a `;` ends the cat and starts an attacker-chosen command.
            # Like the real page, the raw `log` path is printed before the
            # command output — the feed must not be fooled by this copy.
            out = "/var/log/" + html.escape(log) + "\n\n"
            m = re.match(r"[^;]*;\s*echo\s+([^;|&]*)", log)
            if m:
                out += simulate_echo(m.group(1).strip()) + "\n"
            self._send(200, PAGE.format(out=out))
        else:
            # Patched firmware: the value is only reflected, never executed.
            self._send(200, PAGE.format(out="log file not found: " + html.escape(log)))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
