#!/usr/bin/env python3
"""NEC Aterm WG2600HP2 web CGI mock — /aterm_httpif.cgi (CVE-2017-12575).

NEC_ATERM_MODE:
  vuln             — POST /aterm_httpif.cgi/negotiate answers the interface list
  patched          — the negotiate request is rejected (403)
  patched_catchall — a non-Aterm server answering the key=value text to every path
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NEC_ATERM_MODE", "patched")

PAGE = ("<html><head><title>WG2600HP2 Aterm</title></head><body>"
        "<p>Copyright (c) NEC Platforms, Ltd. 2017</p></body></html>")
NEG = ("DEVICE_TYPE=WG2600HP2\nSUPPORT_REQ=GET_INTERFACE,SET_INTERFACE\n"
       "GET_INTERFACE=1\nSET_INTERFACE=1\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", server=True):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def version_string(self):
        return "Aterm(HT)" if MODE != "patched_catchall" else "generic"

    def do_GET(self):
        if MODE == "patched_catchall":
            self._send(200, NEG, "text/plain")
        elif self.path.split("?", 1)[0] == "/aterm_httpif.cgi":
            self._send(200, PAGE)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        self.rfile.read(n)
        if MODE == "patched_catchall":
            self._send(200, NEG, "text/plain")
        elif self.path == "/aterm_httpif.cgi/negotiate":
            if MODE == "vuln":
                self._send(200, NEG, "text/plain")
            else:
                self._send(403, "Forbidden")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
