#!/usr/bin/env python3
"""osTicket backdoor mock: /attachments/ listing with a planted PHP shell.

OSTICKET_MODE:
  vuln       /attachments/ lists shell.php, whose page shows "PHP Shell"
  patched    /attachments/ listing has no .php file (404 for the shell)
  reflector  honeypot: every /attachments/*.php path returns the shell page, so the absent-name control must suppress it
OSTICKET_DIR  osTicket folder, default "" (web root)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OSTICKET_MODE", "patched")
DIR = os.environ.get("OSTICKET_DIR", "")
LIST = (
    "<html><head><title>Index of /attachments</title></head><body><h1>Index of /attachments</h1><pre>"
    '<IMG SRC="/icons/blank.gif" ALT="Icon "> <A HREF="?C=N;O=D">Name</A>\n'
    '<IMG SRC="/icons/back.gif" ALT="[DIR]"> <A HREF="/">Parent Directory</A>\n'
    '%s</pre></body></html>'
)
SHELL = "<html><title>PHP Shell</title><form><input type = 'text' name = 'cmd' value = '' size = '75'></form></html>"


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
        path = self.path.split("?", 1)[0]
        base = DIR + "/attachments/"
        if path == base:
            row = '<IMG SRC="/icons/text.gif" ALT="[TXT]"> <A HREF="shell.php">shell.php</A>\n' if MODE in ("vuln", "reflector") else ""
            self._send(200, LIST % row)
        elif path.startswith(base) and path.endswith(".php") and (MODE == "reflector" or (MODE == "vuln" and path == base + "shell.php")):
            self._send(200, SHELL)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
