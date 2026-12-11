#!/usr/bin/env python3
"""Mock for CVE-2018-3949 (TP-Link TL-R600VPN /help/ path traversal).

Both modes identify as a TP-Link router (`Server: Router Webserver` + a TP-LINK Basic realm).
  vuln    - a raw /help/../ path ending in etc/passwd is served from the filesystem root, but only
            when a Referer header is present (like the real device); without it: 401.
  patched - the same request is refused with 404; the banner is unchanged.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("TPLINK3949_MODE", "patched") == "vuln"

PASSWD = (
    "root:x:0:0:root:/root:/bin/sh\n"
    "bin:x:1:1:bin:/bin:/sbin/nologin\n"
    "nobody:x:99:99:Nobody:/:/sbin/nologin\n"
)


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "Router Webserver"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path  # raw request-target: http.server does not normalise ../
        auth = {"WWW-Authenticate": 'Basic realm="TP-LINK Wireless Router TL-R600VPN"'}
        if path == "/":
            self._send(401, "<html><body>401 Unauthorized - TP-LINK TL-R600VPN</body></html>\n", extra=auth)
        elif path.startswith("/help/") and "../" in path and path.endswith("etc/passwd"):
            if VULN_MODE and self.headers.get("Referer"):
                self._send(200, PASSWD, ct="text/plain")
            elif VULN_MODE:
                self._send(401, "<html><body>401 Unauthorized</body></html>\n", extra=auth)
            else:
                self._send(404, "<html><body>404 Not Found</body></html>\n")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>\n")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
