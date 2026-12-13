#!/usr/bin/env python3
"""APC PowerChute Business Edition /contexthelp mock (no CVE).

GET /security/loginform                 product page ("PowerChute Business Edition")
GET /contexthelp?page=<value>           302 to help/english//<value>

APCPC_MODE
  vuln     the decoded page value goes into the Location header unfiltered (CR/LF kept)
  patched  CR/LF are stripped from the value
  echo     honeypot: 200 on every path, request line echoed in the body
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("APCPC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.path
        if MODE == "echo":
            return self._send(200, "<html><body>PowerChute Business Edition " + unquote(raw) + "</body></html>")
        path, _, query = raw.partition("?")
        if path == "/security/loginform":
            return self._send(200, "<html><title>PowerChute Business Edition</title></html>")
        if path == "/contexthelp" and query.startswith("page="):
            val = unquote(query[len("page="):])
            if MODE != "vuln":
                val = val.replace("\r", "").replace("\n", "")
            head = "HTTP/1.0 302 Moved Temporarily\r\nLocation: help/english//" + val + "\r\nContent-Length: 0\r\n\r\n"
            self.wfile.write(head.encode())
            self.wfile.flush()
            self.close_connection = True
            return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
