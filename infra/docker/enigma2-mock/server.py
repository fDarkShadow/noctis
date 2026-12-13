#!/usr/bin/env python3
# Mock for CVE-2012-1024 / CVE-2012-1025 — Enigma2 web interface /file disclosure.
#
# ENIGMA2_MODE
#   vuln    : /file?file=<path> returns existing files (only /etc/passwd exists).
#   patched : /file is refused (404).
#   blanket : /file returns passwd content for every path.
#   nofp    : vulnerable /file but /web/movielist.rss is not Enigma2.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

from mocklib import serve

MODE = os.environ.get("ENIGMA2_MODE", "patched")
PASSWD = "root:x:0:0:root:/home/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/bin/false\n"
FILES = {"/etc/passwd": PASSWD}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/web/movielist.rss":
            title = "Generic feed" if MODE == "nofp" else "Enigma2 Movielist"
            self._send(200, "<?xml version=\"1.0\"?><rss><channel><title>%s</title></channel></rss>" % title, "application/rss+xml")
        elif u.path == "/file" and MODE != "patched":
            f = parse_qs(u.query).get("file", [""])[0]
            if MODE == "blanket":
                self._send(200, PASSWD)
            elif f in FILES:
                self._send(200, FILES[f])
            else:
                self._send(404, "Not Found")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
