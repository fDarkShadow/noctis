#!/usr/bin/env python3
"""Institute of Current Students postquerypublic.php (CVE-2025-51411).
APP_MODE: vuln prints the database error unescaped, patched escapes it, echo (another application that returns
every posted value). APP_DIR: folder the application is served from."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("APP_MODE", "patched")
DIR = os.environ.get("APP_DIR", "/")
TITLE = "Institute of Current Students" if MODE != "echo" else "Contact us"
PAGE = ('<!doctype html><html><head><title>' + TITLE + '</title></head><body><h3> Welcome Guest</h3>'
        '<form action="" method="POST" name="update"><input type="email" name="email">'
        '<textarea name="squeryx"></textarea><input type="submit" name="update" value="Post Query!"></form>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != DIR + "postquerypublic.php":
            return self._send(404, "Not found")
        self._send(200, PAGE + "</body></html>")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if self.path != DIR + "postquerypublic.php":
            return self._send(404, "Not found")
        email = parse_qs(data).get("email", [""])[0]
        if MODE == "echo":
            return self._send(200, PAGE + "You sent " + email)
        error = "VALUES ('','" + email + "')"
        if MODE == "patched":
            error = html.escape(error)
        self._send(200, PAGE + "<br><Strong>Query Addeding Faliure. Try Again</strong><br> Error Details: "
                   + error + "<br>You have an error in your SQL syntax</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
