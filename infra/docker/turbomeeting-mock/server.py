#!/usr/bin/env python3
# R-HUB TurboMeeting /as/wapi/vmp mock (CVE-2024-38289): meeting_id goes into a SQLite statement.
# TURBO_MODE: vuln, patched (bound parameter), catchall (SUCCEED for everything), other.
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus

from mocklib import serve

MODE = os.environ.get("TURBO_MODE", "patched")


def lookup(value):
    db = sqlite3.connect(":memory:")
    db.execute("create table meeting (id text, password text)")
    db.execute("insert into meeting values ('100200300', 'x')")
    for c in ";-_ ":
        value = value.replace(c, "")
    try:
        if MODE == "vuln":
            return db.execute("select password from meeting where id='%s'" % value).fetchall()
        return db.execute("select password from meeting where id=?", (value,)).fetchall()
    except sqlite3.Error:
        return []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if MODE == "other" or self.path != "/as/wapi/vmp":
            return self._send(404, "Not found")
        value = unquote_plus(raw.partition("meeting_id=")[2])
        status = "SUCCEED" if MODE == "catchall" or lookup(value) else "FAILED"
        self._send(200, "<Response><__Status__>%s</__Status__></Response>" % status)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
