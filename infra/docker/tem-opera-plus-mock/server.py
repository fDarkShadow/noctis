#!/usr/bin/env python3
"""TEM Opera Plus web server (CVE-2024-41988). OTHER=1 is another Microchip device with the same upload form."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TEMOPERA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        name = "Sensor board" if os.environ.get("OTHER") else "TEM Opera Plus FM Transmitter"
        if self.path == "/":
            self._send(200, "<html><head><title>%s</title></head><body>%s</body></html>" % (name, name))
        elif self.path == "/mpfsupload" and MODE == "vuln":
            self._send(200, '<html><body><form method=post action="/mpfsupload" enctype="multipart/form-data">'
                            '<b>MPFS Image Upload</b><p><input type=file name=i> <input type=submit value="Upload">'
                            '</form></body></html>')
        else:
            self._send(401, "Unauthorized")

    def do_POST(self):
        self._send(405, "Method not allowed")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
