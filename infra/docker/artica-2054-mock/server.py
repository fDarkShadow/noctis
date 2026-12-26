#!/usr/bin/env python3
"""Artica Proxy setup wizard (CVE-2024-2054): the build-js object writes a PHP file that is then requested.

ARTICA_MODE: vuln | patched (parameter ignored) | noexec (file written but served as text) | other (not Artica).
"""
import base64
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ARTICA_MODE", "patched")
FILES = {}
WIZARD = "/usr/share/artica-postfix/wizard/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path in ("/", "/fw.login.php"):
            name = "Another product" if MODE == "other" else "Artica Proxy"
            return self._send(200, "<html><head><title>%s</title></head><body>login</body></html>" % name)
        if url.path == "/wizard/wiz.wizard.progress.php":
            raw = parse_qs(url.query).get("build-js", [""])[0]
            if MODE in ("vuln", "noexec") and raw:
                obj = base64.b64decode(raw).decode()
                path = re.search(r's:10:"cache_file";s:(\d+):"([^"]*)"', obj)
                code = re.search(r's:10:"cache_data";a:1:\{s:(\d+):"(.*?)";a:2:', obj, re.S)
                if path and code and int(path[1]) == len(path[2]) and int(code[1]) == len(code[2]) \
                        and path[2].startswith(WIZARD) and path[2][len(WIZARD):] not in FILES:
                    FILES[path[2][len(WIZARD):]] = code[2]
            return self._send(200, "")
        name = url.path[len("/wizard/"):] if url.path.startswith("/wizard/") else ""
        if name in FILES:
            code = FILES[name]
            if MODE == "noexec":
                return self._send(200, '{"%s":{}}' % code)
            m = re.search(r"'NOCTIS'\.\((\d+)\*(\d+)\)", code)
            if "@unlink(__FILE__)" in code:
                del FILES[name]
            return self._send(200, '{"NOCTIS%d":{}}' % (int(m[1]) * int(m[2])))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
