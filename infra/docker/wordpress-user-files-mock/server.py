#!/usr/bin/env python3
"""user files mock (CVE-2025-23953).

UF_MODE: vuln (2.4.2), patched (2.4.3, upload refused), other (another plugin's readme).
UF_CONFIGURED=1: an API key / token is set. UF_PHP=off: stored files are served as text.
No PHP is executed: a stored file that prints "NOCTIS".(a*b) answers with the result and is removed.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("UF_MODE", "patched")
VULN = MODE == "vuln"
CONFIGURED = os.environ.get("UF_CONFIGURED") == "1"
RUN_PHP = os.environ.get("UF_PHP", "on") != "off"
FILES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _raw(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/wp-content/plugins/user-files/readme.txt":
            title = "Another Plugin" if MODE == "other" else "user files"
            version = "2.4.3" if MODE == "patched" else "2.4.2"
            return self._send(200, "== %s ===\r\nStable Tag:%s\r\n" % (title, version), "text/plain")
        content = FILES.get(path)
        if content is None:
            return self._send(404, "Not found", "text/plain")
        code = re.search(r'<\?php echo "NOCTIS"\.\((\d+)\*(\d+)\); @unlink\(__FILE__\);\?>', content)
        if RUN_PHP and code:
            del FILES[path]
            return self._send(200, "NOCTIS%d%s" % (int(code[1]) * int(code[2]), content[code.end():]))
        self._send(200, content, "text/plain")

    def do_POST(self):
        raw = self._raw().decode("latin-1")
        m = re.search(r'name="uploadedfile"; filename="([\w.-]+)"\r\nContent-Type: [^\r]+\r\n\r\n(.*?)\r\n--', raw, re.S)
        if urlsplit(self.path).path == "/" and VULN and m and 'name="addfiles"' in raw:
            FILES["/wp-content/uploads/file_uploads/0/" + m[1]] = m[2]
        self._send(200, "<html><body>Home</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
