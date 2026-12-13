#!/usr/bin/env python3
"""Conceptronic CH3HNAS network storage mock (/login.htm + /cgi-bin/log.cgi traversal).

CONCEPTRONIC_MODE: vuln (log.cgi follows ../ and returns /etc/passwd) |
patched (log.cgi refuses file names with ../) | blanket (honeypot: log.cgi returns a passwd
line whatever the file) | other (not a Conceptronic device)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CONCEPTRONIC_MODE", "patched")
LOGIN = "<html><head><title>CH3HNAS</title></head><body>Conceptronic Grab'n'GO NAS login</body></html>"
PASSWD = "root:x:0:0:root:/root:/bin/sh\nnobody:x:99:99:nobody:/:/bin/false\n"
FILES = {"/etc/passwd": PASSWD}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "other":
            self._send(200, "<html><title>Other</title></html>")
        elif u.path == "/login.htm":
            self._send(200, LOGIN)
        elif u.path == "/cgi-bin/log.cgi":
            parts = u.query.split("&")
            name = parts[1] if len(parts) > 1 else ""
            if MODE == "blanket":
                self._send(200, PASSWD, "text/plain")
            elif MODE == "vuln" and name.startswith("../../"):
                body = FILES.get("/" + name[6:])
                if body is None:
                    self._send(200, "", "text/plain")
                else:
                    self._send(200, body, "text/plain")
            else:
                self._send(200, "Jan  1 00:00:00 nas syslog: started\n", "text/plain")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
