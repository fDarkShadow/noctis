#!/usr/bin/env python3
# Mock for SvelteKit CVE-2026-114063 (vite preview on Windows).
# SVELTEKIT_MODE: vuln (2.70.3 on Windows) | patched (2.70.4) | otherdrive (vuln, project
# on D:, win.ini unreachable) | catchall (returns win.ini for any traversal path).
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SVELTEKIT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")))

    def do_GET(self):
        if self.path == "/":
            self._send(200, '<html data-sveltekit-preload-data><script type="module" src="/_app/immutable/entry/start.js"></script></html>', "text/html")
            return
        path = self.path.lower()
        ini = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
        if path.startswith("/..%5c"):
            if MODE == "catchall":
                self._send(200, ini, "text/plain")
                return
            if MODE in ("vuln", "otherdrive"):
                if MODE == "vuln" and path.endswith("%5cwindows%5cwin.ini"):
                    self._send(200, ini, "text/plain")
                    return
                if path == "/..%5c..%5c..%5c..%5cpackage.json":
                    self._send(200, '{"name":"app","devDependencies":{"@sveltejs/kit":"2.70.3"}}', "application/json")
                    return
        self._send(404, "Not Found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
