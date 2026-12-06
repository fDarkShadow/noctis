#!/usr/bin/env python3
"""Mock for CVE-2021-20837 — Movable Type (CVSS 9.8)
Ported from OpenVAS NASL 2021/sixapart/gb_movable_type_rce_vuln_oct21_active.nasl (GPL-2.0-only, Greenbone Community Feed)."""
import base64, os, re, ssl, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MOVABLETYPE_MODE", "patched")
VULN_MODE = MODE == "vuln"

# Honeypot / tarpit mode (TN): every request gets 200 with /etc/passwd + win.ini
# content, so a feed that takes passwd content as its proof would fire here.
HONEYPOT_BODY = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "; for 16-bit app support\n[fonts]\n[extensions]\n"
)

# The feed's handler name is `printf NOCTIS;expr A + B`; the vuln mock computes
# the sum the way the shell would (nothing runs) and puts it in the Perl error.
# Real Perl backticks interpolate "$" (`$((` would break), so only the
# $-free form is accepted.
B64_RE = re.compile(r"<base64>([A-Za-z0-9+/=]+)</base64>")
ARITH_RE = re.compile(r"^`printf NOCTIS;expr (\d+) \+ (\d+)`$")

# CVE-2013-0209 (mt-upgrade.cgi, unauthenticated core_drop_meta_for_table eval
# injection): our probe base64-encodes a bare `printf NOCTIS;expr A + B` shell
# command (no backticks — it is spliced straight into an eval'd Perl string).
UPGRADE_RE = re.compile(r"steps=core_drop_meta_for_table:([A-Za-z0-9+/=]+)")
ARITH_PLAIN_RE = re.compile(r"^printf NOCTIS;expr (\d+) \+ (\d+)$")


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
        else:
            self._send(404, "Not found")

    def do_POST(self):
        if MODE == "passwd":
            self._send(200, HONEYPOT_BODY)
        elif self.path == "/mt/mt-xmlrpc.cgi":
            data = self._body()
            b = B64_RE.search(data)
            try:
                handler = base64.b64decode(b.group(1)).decode() if b else ""
            except ValueError:
                handler = ""
            m = ARITH_RE.match(handler)
            if VULN_MODE and "mt.handler_to_coderef" in data and m:
                out = f"NOCTIS{int(m.group(1)) + int(m.group(2))}"
                self._send(200, "<?xml version=\"1.0\"?><methodResponse><fault><value><struct>"
                                "<member><name>faultString</name><value><string>Can't locate "
                                f"{out}\n in @INC</string></value></member>"
                                "</struct></value></fault></methodResponse>", ct="text/xml")
            else:
                self._send(200, "<?xml version=\"1.0\"?><methodResponse><fault><value><struct>"
                                "<member><name>faultString</name><value><string>Not allowed</string></value></member>"
                                "</struct></value></fault></methodResponse>", ct="text/xml")
        elif self.path == "/mt-upgrade.cgi":
            data = self._body()
            u = UPGRADE_RE.search(data)
            try:
                cmd = base64.b64decode(u.group(1)).decode() if u else ""
            except ValueError:
                cmd = ""
            m = ARITH_PLAIN_RE.match(cmd)
            if VULN_MODE and m:
                out = f"NOCTIS{int(m.group(1)) + int(m.group(2))}"
                self._send(200, "Can't locate object method \"new\" via package "
                                f"\"{out}\" (perhaps you forgot to load \"{out}\"?) "
                                "at lib/MT/Upgrade.pm line 1234.", ct="text/plain")
            else:
                self._send(200, "Invalid request.", ct="text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
