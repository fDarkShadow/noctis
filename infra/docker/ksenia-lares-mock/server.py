#!/usr/bin/env python3
import base64, json, os, re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("KSENIA_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/xml/info/generalInfo.xml":
            return self._send(404, "Not found")
        auth = self.headers.get("Authorization", "")
        user, password = "", ""
        if auth.startswith("Basic "):
            user, _, password = base64.b64decode(auth[6:]).decode("utf-8", "replace").partition(":")
        expected = "lares" if VULN else "Chang3d-Passw0rd"
        ok = user == "admin" and password == expected
        if VARIANT == "anyauth":
            ok = bool(auth)
        if VARIANT == "open":
            ok = True
        if not ok:
            return self._send(401, "401 Unauthorized: Password required",
                              headers={"WWW-Authenticate": 'Basic realm="Protected"'})
        if VARIANT == "other":
            return self._send(200, "<html><title>NAS admin</title><productName>NAS 16IP</productName></html>", "text/html")
        self._send(200, "<?xml version=\"1.0\"?><generalInfo><productName>lares 48IP</productName>"
                        "<info1></info1></generalInfo>", "text/xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
