#!/usr/bin/env python3
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("WDK_MODE", "patched")
README = "=== WP Directory Kit ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Changes.\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        prefix = "/blog" if MODE == "subdir" else ""
        if url.path == prefix + "/wp-content/plugins/wpdirectorykit/README.txt":
            version = "1.5.5" if MODE in ("patched", "catchall", "slow") else "1.5.4"
            text = README % (version, version)
            if MODE == "other":
                text = "=== Some Other Plugin ===\nStable tag: 1.0\n"
            return self._send(200, text)
        query = parse_qs(url.query).get("field_search", [""])[0]
        if MODE == "vuln":
            # evaluate the injected arithmetic, as the database would
            m = re.match(r"^[^']*' UNION SELECT (\d+)\*(\d+)(,NULL){19}-- -$", query)
            if url.path == "/" and m:
                return self._send(302, "", {"Location": "/?search_location=%d" % (int(m[1]) * int(m[2]))})
        if MODE == "catchall" and query:
            return self._send(302, "", {"Location": "/?search_location=1&q=" + url.query})
        if url.path == "/":
            return self._send(200, "<html>home</html>")
        self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
