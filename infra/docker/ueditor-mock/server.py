#!/usr/bin/env python3
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("UEDITOR_MODE", "patched") == "vuln"
VARIANT = os.environ.get("UEDITOR_VARIANT", "")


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
        self._send(404, "Not found")

    def do_POST(self):
        u = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
        source = parse_qs(body).get("source[]", [""])[0]
        if VARIANT == "echo":
            self._send(200, body)
        elif u.path != "/ueditor/net/controller.ashx" or u.query != "action=catchimage":
            self._send(404, "Not found")
        elif VARIANT == "other":
            self._send(200, json.dumps({"state": "SUCCESS", "list": [{"state": "\u975e\u6cd5 IP", "source": source}]}, separators=(",", ":")))
        else:
            state = "INVALID_URL" if VULN else "File type not allowed"
            entry = {"state": state, "source": source, "url": None}
            self._send(200, json.dumps({"state": "SUCCESS", "list": [entry]}, separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
