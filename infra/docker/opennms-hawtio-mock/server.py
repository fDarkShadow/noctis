#!/usr/bin/env python3
"""The Hawtio proxy and Jolokia routes of OpenNMS, as answered by the opennms/horizon 36.0.3 and 37.0.0 images.

HAWTIO_MODE: vuln | patched
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("HAWTIO_MODE", "patched") == "vuln"
SESSION = "JSESSIONID=node0mocksession.node0"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=None):
        data = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.startswith("/hawtio/proxy/"):
            if not VULN:
                return self._send(302, headers={"Location": "/hawtio/auth/login"})
            if not self.headers.get("Authorization"):
                return self._send(403)
            return self._send(404, headers={"Set-Cookie": SESSION + "; Path=/hawtio; HttpOnly"})
        if self.path == "/hawtio/jolokia/version":
            if VULN and SESSION in self.headers.get("Cookie", ""):
                return self._send(200, '{"request":{"type":"version"},"value":{"agent":"1.7.1","protocol":"7.2"},"status":200}',
                                  {"Content-Type": "text/plain;charset=utf-8"})
            return self._send(403, headers={"Hawtio-Forbidden-Reason": "NONE"})
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
