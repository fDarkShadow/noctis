#!/usr/bin/env python3
import os, re, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
import urllib.request
from mocklib import serve

VULN_MODE = os.environ.get("AVIATRIX_MODE", "patched") == "vuln"

def _fetch(url):
    try:
        urllib.request.urlopen(url, timeout=5)
    except Exception:
        pass


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length)
        raw_str = raw.decode()
        params = parse_qs(raw_str)
        cloud_type = params.get("cloud_type", [""])[0]

        if self.path == "/v1/api":
            # Both modes serve the API action without auth (the fix only
            # sanitises cloud_type), so a presence-only check fires on both.
            plain = cloud_type == "1"
            if VULN_MODE:
                # Shell command substitution runs before the API answers.
                for cmd in re.findall(r"\$\(([^)]*)\)", cloud_type):
                    m = re.match(r"\s*sleep\s+(\d+)\s*$", cmd)
                    if m:
                        time.sleep(min(int(m.group(1)), 10))
                    m = re.search(r"curl\s.*?(https?://\S+)", cmd)
                    if m:
                        threading.Thread(target=_fetch, args=(m.group(1),), daemon=True).start()
                if plain:
                    self._send(200, b'{"return":true,"reason":"","results":["us-east-1","us-west-2"]}')
                else:
                    self._send(200, b'{"return":true,"reason":"","results":[]}')
            else:
                if plain:
                    self._send(200, b'{"return":true,"reason":"","results":["us-east-1","us-west-2"]}')
                else:
                    self._send(200, b'{"return":false,"reason":"Invalid cloud_type"}')
        else:
            self._send(404, b'{"error":"Not found"}')

    def do_GET(self):
        self._send(404, b'{"error":"Not found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
