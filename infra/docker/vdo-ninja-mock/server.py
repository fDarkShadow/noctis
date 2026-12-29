#!/usr/bin/env python3
"""VDO.Ninja examples/control.html mock (CVE-2025-62613).

VDO_MODE: vuln (28.3 page) / patched (28.4 page) / other (another page quoting the same line).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("VDO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != "/examples/control.html":
            self._send(404, "Not found")
            return
        start = '<html><body id="body"><script>var roomID = "undefined"; if (urlParams.has("room")){' \
                'roomID = urlParams.get("room"); }\n'
        sink = 'document.getElementById("body").innerHTML+=url+"/mixer?room="+roomID;\n'
        fixed = 'var mixerURL = url + "/mixer?room=" + encodeURIComponent(roomID);\n' \
                'mixerLink.textContent = mixerURL; bodyElement.appendChild(linkWrapper);\n'
        end = 'var socket = new WebSocket("wss://api.action.wtf:666");</script></body></html>'
        if MODE == "vuln":
            self._send(200, start + sink + end)
        elif MODE == "patched":
            self._send(200, start + fixed + end)
        else:
            self._send(200, "<html><body><pre>" + sink + "</pre></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
