#!/usr/bin/env python3
import os, re, ssl, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs, unquote
from mocklib import serve

MODE = os.environ.get("HFS_MODE", "patched")
VULN_MODE = MODE == "vuln"
# HFS_MODE=echo: a non-HFS server that answers 200 and quotes the raw request
# in the body (debug page / WAF block page / honeypot) — a true negative.
ECHO_MODE = MODE == "echo"


def expand_math(s):
    """Expand the innermost {.add|A|B.} / {.mul|A|B.} macros like HFS does
    (inner macros first), rendering integral floats without decimals."""
    def calc(m):
        a, b = float(m.group(2)), float(m.group(3))
        v = a + b if m.group(1) == "add" else a * b
        return str(int(v)) if v == int(v) else str(v)
    return re.sub(r"\{\.(add|mul)\|\s*(-?[0-9.]+)\s*\|\s*(-?[0-9.]+)\s*\.\}", calc, s)

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw_path = self.path
        decoded_path = unquote(raw_path)

        if ECHO_MODE:
            raw = self.requestline + "\r\n" + str(self.headers)
            self._send(200, "<html><body><pre>" + raw + "</pre>\n" + unquote(raw) + "</body></html>")
            return

        # CVE-2014-6287: HFS < 2.3c null-byte search macro injection. After a
        # %00 in the search value, the rest is run as HFS script: inner
        # {.add|A|B.} macros are expanded first, then
        # {.cookie|NAME|value=V.} adds a Set-Cookie header. Without value= the
        # real cookie macro only reads the browser cookie (no header).
        # Matched before the CVE-2024-23692 cmd=/exec branch.
        m = None
        if "search=" in raw_path and "%00" in raw_path:
            tail = expand_math(decoded_path.split("\x00", 1)[-1])
            m = re.search(r"\{\.cookie\|([^|.]+)\|\s*value=([^|{}]*?)(?:\|[^{}]*)?\.\}", tail)
        if VULN_MODE and m is not None:
            name, value = m.group(1), m.group(2)
            body = b"<html><title>HFS /</title></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", f"{name}={value}; path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        is_injection = "cmd=" in decoded_path and (
            "exec" in decoded_path or "{." in decoded_path
        )

        if VULN_MODE and is_injection:
            parsed = urlparse(decoded_path)
            params = parse_qs(parsed.query)
            cmd = params.get("cmd", [""])[0]
            body = f"<html><body>RESULT:\n{cmd}\n====</body></html>"
            self._send(200, body)
        else:
            self._send(200, "<html><title>HFS - HTTP File Server</title></html>")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
