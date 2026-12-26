#!/usr/bin/env python3
"""Automatic Translation mock (CVE-2024-50493).

AUTOMATIC_TRANSLATION_MODE: vuln or patched (upload refused). MOCK_PHP=off: stored files are served as text.
MOCK_OTHER=1: the readme belongs to another plugin. No PHP is executed: a stored file that
prints "NOCTIS".(a*b) answers with the result and is removed.
"""
import os
import re
import base64
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("AUTOMATIC_TRANSLATION_MODE", "patched") == "vuln"
RUN_PHP = os.environ.get("MOCK_PHP", "on") != "off"
OTHER = os.environ.get("MOCK_OTHER") == "1"
FILES = {}
SLUG = "automatic-translation"
README = ('=== Automatic Translation ===\nStable tag: 1.0.4\n') if VULN else ('=== Automatic Translation ===\nStable tag: 1.0.5\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _raw(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def _stored(self, path):
        content = FILES.get(path)
        if content is None:
            return self._send(404, "Not found", "text/plain")
        code = re.search(r'<\?php echo "NOCTIS"\.\((\d+)\*(\d+)\); @unlink\(__FILE__\);', content)
        if RUN_PHP and code:
            del FILES[path]
            return self._send(200, content[:code.start()] + "NOCTIS%d" % (int(code[1]) * int(code[2])))
        self._send(200, content, "text/plain")

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/wp-content/plugins/%s/readme.txt" % SLUG:
            readme = "=== Another Plugin ===\nStable tag: 1.0\n" if OTHER else README
            return self._send(200, readme, "text/plain")
        self._stored(u.path)

    def do_POST(self):
        u = urlsplit(self.path)
        f = {k: v[0] for k, v in parse_qs(self._raw().decode("latin-1")).items()}
        if parse_qs(u.query).get("rest_route") != ["/automatic-translator/v1/savejson"]:
            return self._send(404, "Not found", "text/plain")
        if not VULN:
            return self._send(401, '{"code":"rest_forbidden"}', "application/json")
        data = f.get("json_data", "")
        if data.startswith("data://text/plain;base64,"):
            FILES["/wp-content/plugins/automatic-translation/overide_files/" + f.get("file_name", "")] = \
                base64.b64decode(data.split(",", 1)[1]).decode("latin-1")
        self._send(200, "done")


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443
