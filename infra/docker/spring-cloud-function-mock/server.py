#!/usr/bin/env python3
"""Mock VMware Spring Cloud Function — CVE-2022-22963 SpEL injection RCE.

Replies follow the real Spring Boot WebFlux error format: a generic 500 JSON
body with no exception message (the SpelEvaluationException only goes to the
server log), in every mode.

SPRING_MODE:
  vuln     — POST /functionRouter "evaluates" the routing-expression header:
             T(java.lang.Thread).sleep(N) delays the reply by N ms, and an
             exec("curl <url>") performs the callback (the emulated RCE).
  patched  — the header is rejected at once (fixed releases refuse T()):
             same 500 JSON, no delay, no callback.
  fetchall — decoy: catch-all server answering 200 on every path that fetches
             every http(s) URL found in any request header, with no delay.
             Must stay clean (soft-404 gate on the OOB branch).
  slow     — decoy: every reply is delayed by a fixed 3.5 s whatever the
             header. Must stay clean (fast control + scaling delay).
  ramp     — decoy: a tarpit whose delay grows by 2.5 s with every POST
             (0, 2.5, 5, 7.5 s…) whatever the header. Must stay clean
             (trailing fast control).
"""
import json
import os
import re
import time
import urllib.request
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SPRING_MODE", "patched")

ROUTING_HEADER = "spring.cloud.function.routing-expression"
URL_RE = re.compile(r"https?://[^\s\"'})]+")
RAMP_COUNT = 0
SLEEP_RE = re.compile(r"T\(\s*java\.lang\.Thread\s*\)\s*\.\s*sleep\(\s*(\d+)\s*\)")


def _fetch(url):
    try:
        urllib.request.urlopen(url, timeout=5).read()
    except Exception:
        pass


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _error(self, path, status, error):
        body = json.dumps({
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "path": path,
            "status": status,
            "error": error,
            "message": None,
            "requestId": uuid.uuid4().hex[:8] + "-1",
        })
        self._send(status, body, "application/json")

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length:
            self.rfile.read(length)

        if MODE == "fetchall":
            for value in self.headers.values():
                for url in URL_RE.findall(value):
                    _fetch(url)
            self._send(200, "OK")
            return

        if MODE == "slow":
            time.sleep(3.5)

        if MODE == "ramp":
            global RAMP_COUNT
            time.sleep(min(RAMP_COUNT * 2.5, 12.0))
            RAMP_COUNT += 1

        if path != "/functionRouter":
            self._error(path, 404, "Not Found")
            return

        expr = self.headers.get(ROUTING_HEADER)
        if MODE == "vuln" and expr:
            m = SLEEP_RE.search(expr)
            if m:
                time.sleep(min(int(m.group(1)), 10000) / 1000.0)
            if "exec(" in expr and "curl" in expr:
                u = URL_RE.search(expr)
                if u:
                    _fetch(u.group(0))
        # Vulnerable (after evaluation), fixed (T() rejected) and plain
        # routing-failure replies all look the same to the client.
        self._error(path, 500, "Internal Server Error")

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "fetchall":
            self._send(200, "OK")
            return
        self._error(path, 404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
