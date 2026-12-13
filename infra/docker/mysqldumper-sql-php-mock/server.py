#!/usr/bin/env python3
"""MySQLDumper sql.php db parameter SQL injection mock (no CVE).

MSD_MODE
  vuln      /mysqldumper/sql.php?db=-' union select 1,2,CONCAT(0x4e4f43544953,A*B,0x454e44) ... computes the value into the table view
  patched   the db parameter is escaped: the table view carries no computed value
  echo      the page echoes the request line into the table view but never computes (the proof must not match)
"""
import os
import re
from urllib.parse import urlsplit, unquote
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MSD_MODE", "patched")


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
        if u.path != "/mysqldumper/sql.php":
            return self._send(404, "Not found")
        db = unquote(u.query)
        extra = ""
        if MODE == "echo":
            extra = "<td>%s</td>" % db
        m = re.search(r"CONCAT\(0x4e4f43544953,(\d+)\*(\d+),0x454e44\)", db)
        if MODE == "vuln" and db.startswith("db=-'") and "union select" in db and m:
            extra = "<td>NOCTIS%dEND</td>" % (int(m.group(1)) * int(m.group(2)))
        self._send(200, "<html><body><h1>Database</h1><h2>Table View</h2><table>%s</table></body></html>" % extra)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
