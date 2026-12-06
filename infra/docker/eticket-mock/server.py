#!/usr/bin/env python3
"""eTicket mock — CVE-2008-5165 (pri parameter SQL injection).

Emulates license.txt (names the release) and index.php, whose priority filter
puts ?pri= into a MySQL query. A lone quote breaks the query and the page
prints MySQL's syntax error.

ETICKET_MODE:
  vuln     eTicket 1.5.7, unescaped pri, errors displayed (QoD 75).
  quiet    eTicket 1.5.7, unescaped pri but errors hidden (version only, QoD 70).
  patched  eTicket 1.7.3, pri cast to int — no error.
  other    not eTicket: license.txt is a plain GPL text, index.php echoes errors
           for any quote (must stay clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("ETICKET_MODE", "patched")
DIRS = ("", "/eTicket")
ERR = ("You have an error in your SQL syntax; check the manual that corresponds "
       "to your MySQL server version for the right syntax to use near '''' at line 1")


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
        u = urlsplit(self.path)
        base = next((d for d in DIRS if u.path in (d + "/license.txt", d + "/index.php")), None)
        if base is None:
            return self._send(404, "Not found")
        if u.path.endswith("/license.txt"):
            if MODE == "other":
                return self._send(200, "GNU GENERAL PUBLIC LICENSE Version 2", "text/plain")
            ver = "1.7.3" if MODE == "patched" else "1.5.7"
            return self._send(200, "eTicket %s\nLicense: GPL v2\n" % ver, "text/plain")
        pri = parse_qs(u.query, keep_blank_values=True).get("pri", [""])[0]
        if MODE == "vuln" and "'" in pri:
            return self._send(200, "<html><body><b>Warning</b>: %s</body></html>" % ERR)
        if MODE == "other" and "'" in pri:
            return self._send(200, "<html><body>Invalid input</body></html>")
        return self._send(200, "<html><body><h1>Support Center</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
