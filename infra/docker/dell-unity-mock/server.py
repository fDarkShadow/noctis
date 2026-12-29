#!/usr/bin/env python3
"""Dell Unity Unisphere REST mock (CVE-2025-22398, CVE-2025-36604, CVE-2025-36605). MOCK_MODE: vuln (5.4.0), patched (5.5.0), old (4.5.1),
fixed (5.5.1), other (a different product exposing a softwareVersion). basicSystemInfo needs no login on a real array.
In vuln mode the login redirect runs the curl command of CVE-2025-36604 found in the path."""
import json
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
VERSIONS = {"vuln": "5.4.0", "patched": "5.5.0", "old": "4.5.1", "other": "4.0.0", "fixed": "5.5.1"}
INJECTION = re.compile(r"^/misc/`curl\$\{IFS\}([A-Za-z0-9.\-]+:\d+)\$\(printf\$\{IFS\}'\\57'\)([A-Za-z0-9\-]+)`/")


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

    def do_GET(self):
        hit = INJECTION.match(self.path)
        if hit and MODE == "vuln":
            try:
                urllib.request.urlopen(f"http://{hit.group(1)}/{hit.group(2)}", timeout=5).close()
            except OSError:
                pass
            return self._send(200, "<html></html>", "text/html")
        if self.path.split("?")[0] != "/api/types/basicSystemInfo/instances":
            return self._send(401, "{}")
        content = {"id": "0", "model": "Storage 9000" if MODE == "other" else "Unity 400", "name": "array01",
                   "softwareVersion": VERSIONS.get(MODE, "5.5.0"), "apiVersion": "14.0", "earliestApiVersion": "4.0"}
        self._send(200, json.dumps({"entries": [{"content": content}]}))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
