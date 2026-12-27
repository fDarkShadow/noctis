#!/usr/bin/env python3
"""ClipArt insert dialog mock (CVE-2024-12726).

CLIPART_MODE    vuln     0.2: the dialog's tag link carries parameter names unescaped
                patched  a hypothetical 0.3 that escapes it
                escaped  0.2 readme, the dialog escapes the name
                blocked  0.2 readme, admin-ajax.php is forbidden
                inactive 0.2 readme, no handler runs ("0", status 400)
                echo     another plugin's readme, every page echoes the query
                other    another plugin's readme
CLIPART_PREFIX  optional directory WordPress lives under, e.g. /blog
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("CLIPART_MODE", "patched")
PREFIX = os.environ.get("CLIPART_PREFIX", "")
README = PREFIX + "/wp-content/plugins/clipart/readme.txt"
AJAX = PREFIX + "/wp-admin/admin-ajax.php"


def readme(version):
    return "=== ClipArt ===\nStable tag: " + version + "\n\n== Changelog ==\n= " + version + " =\n* fix\n"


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

    def _readme(self, path):
        if path != README:
            return False
        if MODE == "other":
            self._send(200, "=== Another Plugin ===\nStable tag: 0.1\n", "text/plain")
        else:
            self._send(200, readme("0.3" if MODE == "patched" else "0.2"), "text/plain")
        return True

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "echo":
            if url.path == README:
                return self._send(200, "=== Another Plugin ===\nStable tag: 0.1\n", "text/plain")
            return self._send(200, "<title>Insert ClipArt</title>#" + unquote(url.query))
        if self._readme(url.path):
            return
        if url.path != AJAX or MODE == "other":
            return self._send(404, "Not found")
        if MODE == "blocked":
            return self._send(403, "Forbidden")
        query = parse_qs(url.query)
        if MODE == "inactive" or "insert_clipart_dialog" not in query:
            return self._send(400, "0")
        link = "&".join(unquote(p.split("=", 1)[0]) + "=1" for p in url.query.split("&"))
        if MODE != "vuln":
            link = link.replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")
        self._send(200, "<html><head><title>Insert ClipArt</title></head><body>"
                        '<ul class="clipart_tags"><li><a href="' + url.path + "?" + link + '&clipart_tags=clipart">All</a></li></ul></body></html>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
