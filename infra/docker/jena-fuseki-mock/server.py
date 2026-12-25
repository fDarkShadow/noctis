#!/usr/bin/env python3
"""Apache Jena Fuseki mock for CVE-2026-86155.

FUSEKI_MODE: vuln (6.2.0, runs SERVICE of a submitted shapes graph), patched (6.3.0, refuses it),
noshacl (6.2.0 without any SHACL service), other (not Fuseki)."""
import json
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer as HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("FUSEKI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        if MODE == "other" or urlsplit(self.path).path != "/$/server":
            return self._send(404, "Not found", "text/plain")
        services = [{"srv.type": "query", "srv.endpoints": ["query"]}]
        if MODE != "noshacl":
            services.append({"srv.type": "shacl", "srv.endpoints": ["shacl"]})
        self._send(200, json.dumps({"version": "6.3.0" if MODE == "patched" else "6.2.0",
                                    "datasets": [{"ds.name": "/ds", "ds.state": True,
                                                  "ds.services": services}]}, indent=2))

    def do_POST(self):
        raw = self._body()
        url = urlsplit(self.path)
        if MODE in ("other", "noshacl") or url.path != "/ds/shacl":
            return self._send(404, "Not found", "text/plain")
        target = re.search(r"SERVICE\s+(?:SILENT\s+)?<(http://[^>]+)>", raw)
        if target and MODE == "patched":
            return self._send(400, "Bad SHACL validation request: SERVICE found in query\n", "text/plain")
        if target:
            try:
                urllib.request.urlopen(target[1] + "?query=SELECT", timeout=5)
            except OSError:
                pass
        self._send(200, "[ a <http://www.w3.org/ns/shacl#ValidationReport> ] .\n", "text/turtle")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
