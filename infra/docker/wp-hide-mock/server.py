#!/usr/bin/env python3
"""WordPress + WP Hide & Security Enhancer mock for CVE-2024-11585. Writes only to memory.

WPH_MODE  vuln      2.5.1, the router writes outside its cache
          patched   2.5.2, "../" is stripped so the copy stays in the cache
          noconfig  2.5.1 never configured: the router answers 500
          catchall  200 with the same stylesheet on every path
          other     no such plugin
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPH_MODE", "patched")
PLUGIN = "/wp-content/plugins/wp-hide-security-enhancer"
STYLE = "body {\n\tmargin: 0;\n}\n"
WRITTEN = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "catchall":
            return self._send(200, STYLE, "text/css")
        if MODE == "other":
            return self._send(404, "Not found")
        if url.path == PLUGIN + "/readme.txt":
            version = "2.5.2" if MODE == "patched" else "2.5.1"
            return self._send(200, "=== WP Hide & Security Enhancer ===\nStable tag: %s\n" % version, "text/plain")
        if url.path == "/":
            return self._send(200, '<link rel="stylesheet" href="/wp-content/themes/noctis-theme/style.css">')
        if url.path == PLUGIN + "/router/file-process.php":
            if not all(k in query for k in ("action", "file_path", "replacement_path")):
                return self._send(200, "")
            if MODE == "noconfig":
                return self._send(500, "There has been a critical error")
            if query["file_path"][0] != "/wp-content/themes/noctis-theme/style.css":
                return self._send(200, "")
            target = query["replacement_path"][0]
            if MODE == "vuln" and target.startswith("/../../../uploads/"):
                WRITTEN["/wp-content/uploads/" + target.rsplit("/", 1)[1]] = STYLE
            return self._send(200, STYLE, "text/css; charset=UTF-8")
        if url.path in WRITTEN:
            return self._send(200, WRITTEN[url.path], "text/css")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443
