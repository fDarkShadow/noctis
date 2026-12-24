#!/usr/bin/env python3
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("N300RT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "Boa/0.94.14rc21"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode(), keep_blank_values=True).items()}

    # MODE: vuln | patched (SSID not run) | slow (every form post is slow) | other (not TOTOLINK)
    def do_GET(self):
        brand = "Router" if MODE == "other" else "TOTOLINK N300RT"
        if self.path in ("/", "/login.htm", "/wlwps.htm"):
            self._send(200, "<html><head><title>%s</title></head></html>" % brand)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        form = self._form()
        if self.path != "/boafrm/formWsc":
            self._send(404, "Not found")
            return
        if MODE == "slow":
            time.sleep(5)
        m = re.fullmatch(r"\$\(sleep (\d+)\)", form.get("targetAPSsid", ""))
        if m and MODE == "vuln" and form.get("triggerPIN"):
            time.sleep(min(int(m.group(1)), 10))
        self._send(200, "<html>OK</html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
