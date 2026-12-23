#!/usr/bin/env python3
"""Version service of Apache Axis2 (CVE-2026-66713)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

# vuln: 2.0.0 under /axis2 | patched: 2.0.1 | root: 1.7.9 at the web root | other: a page quoting the sentence
MODE = os.environ.get("AXIS2_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/xml;charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<html>Hi - the Axis2 version is 1.0</html>", "text/html")
        path = "/services/Version/getVersion" if MODE == "root" else "/axis2/services/Version/getVersion"
        if self.path != path:
            return self._send(404, "Not found", "text/plain")
        version = {"vuln": "2.0.0", "root": "1.7.9"}.get(MODE, "2.0.1")
        self._send(200, '<ns:getVersionResponse xmlns:ns="http://axisversion.sample"><ns:return>'
                        'Hi - the Axis2 version is %s</ns:return></ns:getVersionResponse>' % version)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
