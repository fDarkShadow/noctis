#!/usr/bin/env python3
"""WordPress Floating Social Media Links mock. FSML_MODE: vuln (wpp is included: passwd / win.ini are returned for a
traversal, an absent file gives nothing), patched (wpp ignored), honeypot (every request returns a passwd line)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote
from mocklib import serve

MODE = os.environ.get("FSML_MODE", "patched")
PATH = "/wp-content/plugins/floating-social-media-links/fsml-hideshow.js.php"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != PATH:
            return self._send(404, "Not found")
        w = unquote((parse_qs(u.query, keep_blank_values=True).get("wpp") or [""])[0])
        w = w.split("\x00")[0]
        if MODE == "honeypot":
            return self._send(200, PASSWD)
        if MODE == "vuln":
            tail = re.sub(r"^(\.\./)+", "", w)
            if tail == "etc/passwd":
                return self._send(200, PASSWD)
            if tail == "windows/win.ini":
                return self._send(200, WININI)
            return self._send(200, "<br /><b>Warning</b>: include() failed")
        self._send(200, "/* floating social media links */")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
