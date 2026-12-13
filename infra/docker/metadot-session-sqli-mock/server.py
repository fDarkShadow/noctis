#!/usr/bin/env python3
"""Metadot index.pl auto_login key SQL injection mock (no CVE).

MD_MODE
  vuln      /metadot/index.pl?isa=Session&op=auto_login prints the failed sqlSelect call quoting the key
  patched   the key is not echoed in an SQL error
  catchall  every path prints the sqlSelect error with the whole query string (the plain-key control must keep it clean)
"""
import os
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _err(self, key):
        k = key.replace("'", "\\'")
        return ("<html><body>Error: DBAccess::sqlSelect('DBAccess', 'uid', 'session', "
                "'sessionid=\\'%s\\'') failed: syntax error</body></html>" % k)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query, keep_blank_values=True)
        key = (q.get("key") or [""])[0]
        if MODE == "catchall":
            return self._send(200, self._err(key or "x"))
        if u.path == "/metadot/index.pl" and q.get("isa") == ["Session"] and q.get("op") == ["auto_login"]:
            if MODE == "vuln" and "'" in key:
                return self._send(200, self._err(key))
            return self._send(200, "<html><body>Welcome</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
