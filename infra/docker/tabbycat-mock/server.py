#!/usr/bin/env python3
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TABBYCAT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, obj):
        body = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api":
            root = {"_links": {"v1": "http://mock/api/v1"}, "timezone": "UTC"}
            if MODE != "other":
                root["version"] = {"vuln": "2.12.1", "vuln29": "2.9.3"}.get(MODE, "2.12.2")
                # Releases before 2.10 publish no version_name.
                if MODE != "vuln29":
                    root["version_name"] = "Ukrainian Levkoy"
            self._send(200, root)
        else:
            self._send(404, {"detail": "Not found."})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/api/v1/tournaments":
            self._send(404, {"detail": "Not found."})
        elif MODE == "patched":
            self._send(401, {"detail": "Authentication credentials were not provided."})
        else:
            required = ["This field is required."]
            self._send(400, {"name": required, "slug": required})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
