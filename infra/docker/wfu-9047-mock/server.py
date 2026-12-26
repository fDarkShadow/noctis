#!/usr/bin/env python3
"""WordPress File Upload downloader export branch: vuln (4.24.11), patched (4.24.12), errors shown, broken, other."""
import os
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("WFU_MODE", "patched")
BASE = os.environ.get("WFU_BASE", "") + "/wp-content/plugins/wp-file-upload/"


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
        if url.path == BASE + "readme.txt":
            title = "Contact Form" if MODE == "other" else "Wordpress File Upload"
            return self._send(200, "=== %s ===\nStable tag: \"trunk\"\n" % title, "text/plain")
        if url.path != BASE + "wfu_file_downloader.php":
            return self._send(404, "Not found")
        if MODE == "broken":  # the script cannot run at all
            return self._send(500, "")
        if "file" not in parse_qs(url.query) or MODE == "patched":
            return self._send(200, "")
        c = SimpleCookie(self.headers.get("Cookie", ""))
        if "wfu_ABSPATH" not in c:
            return self._send(200, "")
        if MODE == "debug":
            return self._send(200, "<br />\n<b>Fatal error</b>:  Uncaught Error: Failed opening required '%swp-load.php'"
                              % c["wfu_ABSPATH"].value)
        return self._send(500, "")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
