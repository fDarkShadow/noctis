#!/usr/bin/env python3
"""Novell NetWare Enterprise Web Server — Perl 5.003 web handler (CVE-2002-1436).

NETWARE_MODE:
  vuln        /perl and /perl/ run the POSTed body as Perl (minimal print() emulation:
              string literals and integer a*b / a+b products) and send its output as
              the CGI reply.
  vuln_slash  only /perl/ is mapped to the handler (/perl answers 404).
  patched     fixed handler: a POST without a script name is refused with an error
              page that reflects the posted body verbatim (echo-style TN).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NETWARE_MODE", "patched")
SERVER = "NetWare-Enterprise-Web-Server/5.1"

PRINT_RE = re.compile(r'^\s*print\s*\((.*)\)\s*;\s*$', re.S)
ARG_RE = re.compile(r'\s*(?:"((?:[^"\\]|\\.)*)"|(\d+)\s*([*+])\s*(\d+)|(\d+))\s*(?:,|$)', re.S)


def perl_print(code):
    """Return the output of a single print(...) statement, or None if unsupported."""
    m = PRINT_RE.match(code)
    if not m:
        return None
    args, out, pos = m.group(1), "", 0
    while pos < len(args):
        a = ARG_RE.match(args, pos)
        if not a or a.end() == pos:
            return None
        if a.group(1) is not None:
            out += a.group(1).replace("\\r", "\r").replace("\\n", "\n").replace('\\"', '"')
        elif a.group(2) is not None:
            x, op, y = int(a.group(2)), a.group(3), int(a.group(4))
            out += str(x * y if op == "*" else x + y)
        else:
            out += a.group(5)
        pos = a.end()
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Server", SERVER)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handler_path(self):
        if MODE == "vuln_slash":
            return self.path == "/perl/"
        return self.path in ("/perl", "/perl/")

    def do_GET(self):
        if self.path == "/":
            self._send(200, "<html><head><title>NetWare Enterprise Web Server</title></head>"
                            "<body><h1>Novell NetWare 5.1</h1></body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("latin-1") if n else ""
        if not self._handler_path():
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        if MODE in ("vuln", "vuln_slash"):
            out = perl_print(body)
            if out is None:
                return self._send(500, "<html><body><h1>Server Error</h1>"
                                       "<p>syntax error at - line 1</p></body></html>")
            head, sep, rest = out.partition("\r\n\r\n")
            ct = "text/plain"
            if sep and head.lower().startswith("content-type:"):
                ct = head.split(":", 1)[1].strip()
                out = rest
            return self._send(200, out, ct)
        # patched: refuse, reflecting the posted body
        self._send(200, "<html><body><h1>Perl handler error</h1>"
                        "<p>No script specified. Request body:</p><pre>"
                        + body + "</pre></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
