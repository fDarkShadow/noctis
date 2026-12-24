#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GROCERYMART_MODE", "patched")   # vuln | patched (users.json removed) | other (another shop)
BASE = os.environ.get("GROCERYMART_BASE", "")
USERS = """{
    "username": [{
            "firstname": "Test",
            "lastname": "User",
            "username": "mockuser",
            "address": "1 Mock Street",
            "password": "mockpassword"
        }
    ]
}"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == BASE + "/":
            title = "Other Shop" if MODE == "other" else " GROCERYMart "
            return self._send(200, "<html><head><title>%s</title></head><body></body></html>" % title)
        if self.path == BASE + "/json/users.json" and MODE != "patched":
            return self._send(200, USERS, "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
