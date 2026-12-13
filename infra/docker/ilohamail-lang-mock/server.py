#!/usr/bin/env python3
"""IlohaMail mock — /ilohamail/index.php?lang=./notes.txt%00 (and int_lang).

ILM_MODE:
  vuln     lang / int_lang=./notes.txt\\x00 prints notes.txt between </HEAD> and <BODY>, other files give an empty head
  patched  the language parameter is validated (ignored)
  always   every request prints the notes text in the head (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("ILM_MODE", "patched")
PAGE = "<HTML><HEAD><TITLE>IlohaMail</TITLE></HEAD>%s\n<BODY>login</BODY></HTML>"
NOTES = "New strings added in this release\n"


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
        if u.path != "/ilohamail/index.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query)
        v = (q.get("lang") or q.get("int_lang") or [""])[0].rstrip("\x00")
        if MODE == "always" or (MODE == "vuln" and v == "./notes.txt"):
            return self._send(200, PAGE % NOTES)
        self._send(200, PAGE % "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
