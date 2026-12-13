#!/usr/bin/env python3
"""phpBugTracker bug.php op=vote bugid SQL injection mock (no CVE).

PBT_MODE
  vuln      /bug.php?op=vote&bugid=<value with a quote> prints a PEAR "DB Error: syntax error" page
  patched   the value is cast to an integer: no error
  catchall  every path prints the DB error (the feed's plain-id control must keep it clean)
"""
import os
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PBT_MODE", "patched")
ERR = "<html><body>DB Error: syntax error<br>SELECT * FROM bug WHERE bug_id = 1'</body></html>"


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

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query, keep_blank_values=True)
        if MODE == "catchall":
            return self._send(200, ERR)
        if u.path == "/bug.php" and q.get("op") == ["vote"]:
            if MODE == "vuln" and "'" in (q.get("bugid") or [""])[0]:
                return self._send(200, ERR)
            return self._send(200, "<html><body>Bug 1</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
