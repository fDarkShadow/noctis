#!/usr/bin/env python3
"""net2ftp mock (skins/mobile/admin1.template.php, under /net2ftp only).

NET2FTP_MODE: vuln (the skin directory parameter is included without checks: passwd / win.ini are returned) |
patched (the parameter is validated, the page returns an empty template) |
blanket (honeypot: every request returns passwd-like content)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("NET2FTP_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"
PAGE = "/net2ftp/skins/mobile/admin1.template.php"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.2.14"
    sys_version = ""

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
        parts = urlsplit(self.path)
        if parts.path != PAGE:
            return self._send(404, "Not found")
        q = unquote(parts.query)
        if MODE == "blanket":
            return self._send(200, PASSWD)
        if MODE == "vuln":
            if q.endswith("/etc/passwd\x00"):
                return self._send(200, PASSWD)
            if q.endswith("/windows/win.ini\x00"):
                return self._send(200, WININI)
            return self._send(200, "<html>Warning: include() failed to open stream</html>")
        self._send(200, "<html><body>net2ftp template</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
