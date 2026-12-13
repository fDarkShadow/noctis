#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

FRONT = "<html><head><title>WebPagetest - Website Performance and Optimization Test</title></head></html>"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        mode = os.environ.get("WPT_MODE", "patched")
        u = urlsplit(self.path)
        if u.path == "/index.php":
            self._send(200, FRONT)
        elif u.path == "/gettext.php":
            f = parse_qs(u.query).get("file", [""])[0]
            if mode == "always":
                self._send(200, PASSWD)
            elif mode == "vuln" and f.endswith("/etc/passwd"):
                self._send(200, PASSWD)
            elif mode == "vuln" and f.endswith("/windows/win.ini"):
                self._send(200, WININI)
            else:
                self._send(200, "")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
