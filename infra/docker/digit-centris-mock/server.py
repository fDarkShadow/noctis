#!/usr/bin/env python3
# DIGIT CENTRIS ERP. Modes: vuln, patched, other (another product with the same script name),
# catchall (every request answers with a page quoting an SQL error),
# flaky (the second POST fails once with a database error).
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit
from mocklib import serve

MODE = os.environ.get("CENTRIS_MODE", "patched")
ERROR = "You have an error in your SQL syntax; check the manual"


class Handler(BaseHTTPRequestHandler):
    posts = 0

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, "<html>CENTRIS help: " + ERROR + "</html>")
        if urlsplit(self.path).path == "/":
            name = "Office portal" if MODE == "other" else "DIGIT CENTRIS ERP"
            return self._send(200, "<html><title>%s</title></html>" % name)
        self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        if MODE == "catchall" or urlsplit(self.path).path != "/korisnikinfo.php":
            return self.do_GET()
        if MODE == "flaky":
            Handler.posts += 1
            if Handler.posts == 2:
                return self._send(200, "<b>Warning</b>: " + ERROR)
        value = parse_qs(data).get("datum1", [""])[0]
        if "'" in value and MODE in ("vuln", "other"):
            return self._send(200, "<b>Warning</b>: " + ERROR)
        self._send(200, "<html><table><tr><td>Lista</td></tr></table></html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
