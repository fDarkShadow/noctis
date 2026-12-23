#!/usr/bin/env python3
"""Quick Playground 1.3.1 (vuln) / 1.3.2 (patched) readme and REST index (QP_VERSION overrides the readme version); noindex: route index disabled."""
import os, time, re
from urllib.parse import unquote_plus, urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("QP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE != "other" and url.path == "/wp-content/plugins/quick-playground/readme.txt":
            v = os.environ.get("QP_VERSION") or ("1.3.2" if MODE == "patched" else "1.3.1")
            self._send(200, f"=== Quick Playground ===\nStable tag: {v}\n")
        elif MODE in ("vuln", "patched") and "rest_route=/quickplayground/v1" in unquote_plus(url.query):
            routes = ["sync_ids", "upload_image"] + (["authorize_sync"] if MODE == "patched" else [])
            body = ",".join(f'"/quickplayground/v1/{r}":{{}}' for r in routes)
            self._send(200, f'{{"namespace":"quickplayground/v1","routes":{{{body}}}}}', "application/json")
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
