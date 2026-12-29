#!/usr/bin/env python3
"""Mock of the MyClub article list for CVE-2025-57423.

MYCLUB_MODE  "vuln" puts the title filter into the SQL text, "patched" binds it,
             "other" is another application with the same SQL error
"""
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MYCLUB_MODE", "patched")
FOOTER = "Portal" if MODE == "other" else '<a href="https://github.com/jebissey/MyClub/releases">V0.5</a>'
PAGE = "<html><head><title>Articles</title></head><body><table></table><footer>%s</footer></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/articles":
            self._send(404, "Not found")
            return
        title = parse_qs(url.query).get("title", [""])[0]
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE Article (Title TEXT)")
        try:
            if title and MODE != "patched":
                db.execute("SELECT * FROM Article WHERE Title LIKE '%" + title + "%'")
            else:
                db.execute("SELECT * FROM Article WHERE Title LIKE ?", ("%" + title + "%",))
        except sqlite3.Error as err:
            # The real application answers 200 with its error page.
            self._send(200, "<h1>500</h1><h2>Internal error: SQLSTATE[HY000]: General error: 1 %s</h2>" % err)
            return
        self._send(200, PAGE % FOOTER)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
