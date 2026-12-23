#!/usr/bin/env python3
"""YouDataSum CPAS CVE-2025-57529: archive report search whose dah parameter reaches SQL.

CPAS_SLOW=1: every answer is slow (a loaded server). CPAS_THROTTLE=1: slow from the second request on. CPAS_OTHER=1: another application."""
import os
import re
import time
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

VULN = os.environ.get("CPAS_MODE", "patched") == "vuln"
SEEN = 0


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if os.environ.get("CPAS_OTHER") == "1" or self.path != "/cpasm4/cpasList/findArchiveReportByDah":
            return self._send(404, "Not found")
        pause = re.search(r"SLEEP\((\d+)\)", parse_qs(body).get("dah", [""])[0])
        global SEEN
        SEEN += 1
        if os.environ.get("CPAS_SLOW") == "1" or (os.environ.get("CPAS_THROTTLE") == "1" and SEEN > 1):
            time.sleep(6.5)
        elif VULN and pause:
            time.sleep(min(int(pause.group(1)), 10))
        self._send(200, '{"total":0,"rows":[]}', "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
