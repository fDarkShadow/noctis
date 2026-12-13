#!/usr/bin/env python3
"""ADH-Web server IP camera mock. ADH_MODE: vuln (variable.cgi serves the configuration) | patched (401) |
echo (every variable answers the configuration -> the unknown-variable control suppresses it) |
other (not an ADH-Web camera)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("ADH_MODE", "patched")
CFG = "telm_cam_protocol=http\nsupported_streams=mjpeg\naspect_ratio=4:3\nlens_type=fixed\n"
FRAME = "<html><body><div id=\"ipCamera\">Camera</div></body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "ADH-Web"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, server=None):
        body = body.encode()
        self.send_response(code, None)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "other":
            return self._send(404, "Not found")
        if u.path == "/gui/gui_outer_frame.shtml":
            return self._send(200, FRAME)
        if u.path == "/variable.cgi":
            if MODE == "patched":
                return self._send(401, "Unauthorized")
            var = (parse_qs(u.query).get("variable") or [""])[0]
            return self._send(200, CFG if MODE == "echo" or var == "camconfig[0]" else "")
        self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
