#!/usr/bin/env python3
"""canSnippet tags.php (CVE-2026-160552), backed by an in-memory SQLite.

vuln: the tag is concatenated into the query, as in 2.0.0. patched: the tag is
a bound parameter. reflect: an unrelated page echoing the query string."""
import html
import os
import sqlite3
from urllib.parse import parse_qs, unquote, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve   # provided by noctis/py-mock-base

MODE = os.environ.get("CANSNIPPET_MODE", "patched")


def search(tag):
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE snippets(ID INTEGER PRIMARY KEY, username, language, description, "
               "name, code, date, private, highlight, lines, tags, score, rate_counter)")
    if MODE == "vuln":
        return db.execute("SELECT * FROM snippets WHERE tags LIKE '%" + tag + "%' ").fetchall()
    return db.execute("SELECT * FROM snippets WHERE tags LIKE ?", ("%" + tag + "%",)).fetchall()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "reflect":
            return self._send(200, "<p>" + html.escape(unquote(self.path), quote=False) + "</p>")
        if url.path != "/tags.php":
            return self._send(404, "Not found")
        tag = parse_qs(url.query).get("tag", [""])[0]
        out = "<title>canSnippet</title><h1>Tag results: %s</h1>" % tag
        try:
            rows = search(tag)
        except sqlite3.Error:
            return self._send(500, "")
        if tag in [t.strip() for t in tag.split(",")]:
            for row in rows:
                out += '<h2><a href="details.php?id=%s">%s</a> [%s] </h2>' % (row[0], row[4], row[2])
        self._send(200, out + "</div></body></html>")

if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
