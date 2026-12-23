#!/usr/bin/env python3
"""Dromara Skyeye OnlyOffice save callback (CVE-2026-107781). SKYEYE_MODE: vuln (fetches url when status is 2 or 3), patched (requires a login), gateway (vulnerable, only reachable through the gateway prefix)."""
import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("SKYEYE_MODE", "patched")

def fetch(url):
    try:
        urllib.request.build_opener(urllib.request.ProxyHandler({})).open(url, timeout=10)
    except (OSError, ValueError):
        pass



class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        prefix = "/pro/diskCloud" if MODE == "gateway" else ""
        if self.path != prefix + "/post/FileConsoleController/editUploadOfficeFileById":
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(200, '{"returnCode":"-9000","returnMessage":"login"}', "application/json")
        try:
            params = json.loads(body)
            status, url, key = int(params["status"]), params["url"], params["key"]
        except (ValueError, KeyError, TypeError):
            return self._send(200, '{"returnCode":"-9999"}', "application/json")
        if status in (2, 3) and key.startswith("noctis"):
            fetch(url)
        self._send(200, '{"returnCode":"-9999"}', "application/json")

if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
