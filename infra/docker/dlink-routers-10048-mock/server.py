#!/usr/bin/env python3
"""Mock for D-Link DIR-300 rev B / DIR-600 command.php unauthenticated command
execution (CVE-2013-10048, CVE-2013-10069).

Pure string/regex simulation of the two harmless commands the feed sends. NO
subprocess / os.system / exec / eval / file I/O / real command execution.

Vuln mode (DLINK_10048_MODE=vuln): POST /command.php evaluates
    echo NOCTIS`expr A '*' B`    and    echo NOCTIS$((A*B))
the way a shell would (the product is computed here from the posted operands,
so the answer is per-run, never a constant) and returns the output as
text/plain, like the real page. Any other command gets an empty 200.
    DLINK_10048_SHELL=noexpr simulates a minimal BusyBox without the expr
    applet: the expr form prints "sh: expr: not found" and a bare "NOCTIS",
    so only the $((...)) form (second request) proves execution.
Patched mode: command.php no longer runs anything — it reflects the posted
cmd field verbatim in a 200 (the strongest reflection a TN can face).
"""
import os
import re
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("DLINK_10048_MODE", "patched") == "vuln"
NO_EXPR = os.environ.get("DLINK_10048_SHELL", "") == "noexpr"

EXPR_RE = re.compile(r"^echo NOCTIS`expr (\d+) '\*' (\d+)`;?\s*$")
ARITH_RE = re.compile(r"^echo NOCTIS\$\(\((\d+)\*(\d+)\)\);?\s*$")


class Handler(BaseHTTPRequestHandler):
    server_version = "Linux, HTTP/1.1, DIR-600 Ver 2.14"
    sys_version = ""

    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _cmd(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(n).decode("latin-1") if n else ""
        for part in raw.split("&"):
            if part.startswith("cmd="):
                # The device form parser decodes %XX; a raw body passes as is.
                return unquote(part[4:], encoding="latin-1")
        return None

    def do_POST(self):
        if self.path.split("?")[0] != "/command.php":
            self._send(404, "Not found")
            return
        cmd = self._cmd()
        if cmd is None:
            self._send(200, "")
            return
        if not VULN_MODE:
            self._send(200, cmd + "\n")
            return
        m = EXPR_RE.match(cmd)
        if m:
            if NO_EXPR:
                self._send(200, "sh: expr: not found\nNOCTIS\n")
            else:
                self._send(200, "NOCTIS%d\n" % (int(m.group(1)) * int(m.group(2))))
            return
        m = ARITH_RE.match(cmd)
        if m:
            self._send(200, "NOCTIS%d\n" % (int(m.group(1)) * int(m.group(2))))
            return
        self._send(200, "")

    def do_GET(self):
        if self.path == "/":
            self._send(200, "<html><head><title>D-LINK SYSTEMS, INC. | WIRELESS ROUTER | HOME</title></head>"
                       "<body>DIR-600</body></html>", "text/html")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
