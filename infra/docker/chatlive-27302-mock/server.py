#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: affected release, injectable; patched: fixed behaviour; version: affected release without the injectable answer; other: another product;
# echo: every URL answers 200 and repeats the request.
MODE = os.environ.get("CHATLIVE_MODE", "patched")
VERSION = "2.0.2" if MODE == "patched" else "2.0.1"
README = "=== CHATLIVE - Support online chat ===\nStable tag: %s\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self, form):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "echo":
            return self._send(200, "%s %s" % (self.path, form))
        if MODE == "other":
            return self._send(404, "Not found")
        if url.path == "/wp-content/plugins/chatlive/readme.txt":
            return self._send(200, README % VERSION, "text/plain")
        if url.path == "/wp-admin/admin-ajax.php" and form.get("action") == ["chat_client"]:
            session = form.get("session_id", [""])[0]
            item = '<li id="mError" times=""><span>No messages</span></li>'
            if MODE == "vuln" and session == "0 UNION SELECT 1,2,1337*3,4,0,6,CHAR(110,99) #":
                item = '<li id="m1" times="4"><span>nc&nbsp;says:&nbsp;</span>4011</li>'
            if MODE == "vuln" and os.environ.get("CHATLIVE_SHORT_TAGS") == "off":
                item = item.replace("says:", "<? _e('dice:','chatlive');?>")
            return self._send(200, '<ul id="list">%s</ul><input type="hidden" name="session_id" value="%s" />' % (item, session))

        self._send(404, "Not found")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
