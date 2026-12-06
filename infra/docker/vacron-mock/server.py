#!/usr/bin/env python3
"""Mock for CVE-2025-34043 — Vacron NVR (CVSS 10.0)
Ported from OpenVAS NASL 2017/gb_vacron_nvr_rce_vuln.nasl (GPL-2.0-only, Greenbone Community Feed)."""
import os, re, ssl, threading, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("VACRON_MODE", "patched")
# vuln: shell with $((...)); noarith: vulnerable runner without arithmetic
# expansion (exercises the passwd + absent-file control fallback); passwd:
# honeypot that serves passwd content for every request.
VULN_MODE = MODE in ("vuln", "noarith")

# Honeypot / tarpit mode (TN): every request gets 200 with /etc/passwd + win.ini
# content, so a feed that takes passwd content as its proof would fire here.
HONEYPOT_BODY = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "; for 16-bit app support\n[fonts]\n[extensions]\n"
)
PASSWD = "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
ARITH_RE = re.compile(r"^echo NOCTIS\$\(\((\d+)\+(\d+)\)\)$")


def run_command(cmd, arith=True):
    """Emulate the recorder shell for the commands the feed sends (nothing runs).
    arith=False models a runner without $((...)) expansion (prints it as is)."""
    cmd = cmd.strip()
    m = ARITH_RE.match(cmd)
    if m:
        return (f"NOCTIS{int(m.group(1)) + int(m.group(2))}\n" if arith
                else cmd[len("echo "):] + "\n")
    if cmd == "cat /etc/passwd":
        return PASSWD
    if cmd.startswith("cat "):
        return f"cat: can't open '{cmd[4:]}': No such file or directory\n"
    return ""


class Handler(BaseHTTPRequestHandler):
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

    def _body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        return self.rfile.read(n).decode("utf-8", "replace") if n else ""

    def do_GET(self):
        if MODE == "passwd":
            self._send(200, HONEYPOT_BODY)
        elif VULN_MODE and self.path.startswith("/board.cgi") and "cmd=" in self.path:
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            self._send(200, run_command(qs.get("cmd", [""])[0], MODE == "vuln"))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        if MODE == "passwd":
            self._send(200, HONEYPOT_BODY)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
