#!/usr/bin/env python3
"""airControl mock. AIRCONTROL_MODE=vuln evaluates the #{a*b} of actionOutcome into the redirect, patched ignores
actionOutcome, otherapp is a different Seam application that evaluates it too."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("AIRCONTROL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/.seam":
            outcome = parse_qs(url.query).get("actionOutcome", [""])[0]
            m = re.search(r"#\{(\d+)\*(\d+)\}", outcome)
            if MODE != "patched" and m:
                target = "/noctis.seam?r=%d&cid=12" % (int(m.group(1)) * int(m.group(2)))
            else:
                target = "/login.seam?cid=12"
            self._send(302, "", headers={"Location": target})
        elif url.path == "/":
            title = "Inventory" if MODE == "otherapp" else "airControl"
            self._send(200, "<html><head><title>%s</title></head><body></body></html>" % title)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
