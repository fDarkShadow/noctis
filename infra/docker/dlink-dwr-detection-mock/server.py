#!/usr/bin/env python3
"""D-Link DWR router web interface detection mock (no CVE).

GET /EXCU_SHELL, /js/func.js, /data.ria?DynUpdate=about_sys, /login.htm

DWRDET_MODE
  vuln     /EXCU_SHELL, /js/func.js and the about_sys data name DWR-921, /login.htm carries the setup page
  patched  none of the pages is served (404)
  echo     every path returns the /js/func.js body (control must suppress it)
  partial  200 pages without a DWR model name (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DWRDET_MODE", "patched")
PAGES = {
    "/EXCU_SHELL": '<html><body><input type="hidden" value="DWR-921_V1.0.0"/></body></html>',
    "/js/func.js": 'var model_name="DWR-921";',
    "/data.ria": '{"fw":"1","model_name":"DWR-921","hw":"A1"}',
    "/login.htm": '<html><head><title>Welcome to D-Link Router Setup</title></head><script>var str_login_desc = "Login to D-Link DWR-921";</script></html>',
}
PARTIAL = "<html><head><title>Welcome</title></head><body>model_name=\"DIR-615\"</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGES["/js/func.js"])
        if path in PAGES:
            if MODE == "vuln":
                if path == "/EXCU_SHELL" and self.headers.get("cmdnum") != "1":
                    return self._send(404, "Not found")
                return self._send(200, PAGES[path])
            if MODE == "partial":
                return self._send(200, PARTIAL)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
