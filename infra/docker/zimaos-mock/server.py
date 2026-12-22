#!/usr/bin/env python3
"""ZimaOS mock: vuln proxies anonymously, patched asks for a token, other = a site that serves its index for every path."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("ZIMA_MODE", "patched")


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

    def do_GET(self):
        index = "<!doctype html><html><head><title>ZimaOS</title></head></html>"
        if MODE == "other":
            index = index.replace("ZimaOS", "Dashboard")  # proxies like the vuln mode: only the gate differs
        if self.path.startswith("/v1/sys/proxy?"):
            if MODE == "patched":
                return self._send(401, '{"message":"missing or malformed jwt"}', "application/json")
            url = parse_qs(urlsplit(self.path).query).get("url", [""])[0]
            host = urlsplit(url).netloc
            msg = 'Get "%s": dial tcp %s: connect: connection refused' % (url, host)
            return self._send(500, json.dumps({"success": 500, "message": msg}), "application/json")
        self._send(200, index, "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
