#!/usr/bin/env python3
"""IndieBlocks image proxy mock. IB_MODE: vuln (0.13.1, proxy fetches url), patched (0.13.2, route removed), other (another plugin's readme)."""
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("IB_MODE", "patched")
VERSION = "0.13.1" if MODE != "patched" else "0.13.2"
TITLE = "Another Plugin" if MODE == "other" else "IndieBlocks"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/wp-content/plugins/indieblocks/readme.txt":
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, VERSION), "text/plain")
        if query.get("rest_route") == ["/indieblocks/v1/imageproxy"] and MODE == "vuln":
            target = query.get("url", [""])[0]
            try:
                urllib.request.urlopen(target, timeout=5).close()
            except Exception:
                pass
            return self._send(200, '{"code":"unkown_error"}')
        return self._send(404, '{"code":"rest_no_route"}')

class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


if __name__ == "__main__":
    serve(Handler, Server)
