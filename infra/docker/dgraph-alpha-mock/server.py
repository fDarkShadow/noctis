#!/usr/bin/env python3
# Mock of the Dgraph Alpha HTTP port (CVE-2026-41492).
# vuln: /debug/vars lists the command line with the --security token. patched: no cmdline.
# notoken: cmdline without a token. other: another Go program exposing expvar.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DGRAPH_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", reason=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code, reason)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/debug/vars":
            return self._send(404, "404 page not found\n")
        lines = []
        if MODE == "vuln":
            lines.append('"cmdline": ["dgraph","alpha","--my=localhost:7080","--security","token=NoctisMockTok;"],')
        elif MODE == "notoken":
            lines.append('"cmdline": ["dgraph","alpha","--my=localhost:7080"],')
        elif MODE == "other":
            lines.append('"cmdline": ["/usr/bin/exporter","alpha","--security","token=abc;"],')
        if MODE != "other":
            lines.append('"dgraph_config": {},')
        lines.append('"memstats": {"Alloc":1}')
        self._send(200, "{\n" + "\n".join(lines) + "\n}\n", "application/json; charset=utf-8")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
