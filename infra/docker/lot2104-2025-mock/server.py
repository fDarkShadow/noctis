#!/usr/bin/env python3
"""Mock for lot 2104 (CVE 2025): LOT2104_APP selects the product, LOT2104_MODE vuln / patched.

LOT2104_APP=other is an unrelated server that must stay clean. LOT2104_VARIANT=slow (ictbroadcast)
delays every request alike; LOT2104_VARIANT=sysaid_sub serves SysAid under /sysaid.
"""
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve  # provided by noctis/py-mock-base

VULN = os.environ.get("LOT2104_MODE", "patched") == "vuln"
APP = os.environ.get("LOT2104_APP", "other")
VARIANT = os.environ.get("LOT2104_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")

    def do_GET(self):
        path = self.path.split("?")[0]
        if APP == "aquatronica" and path == "/":
            return self._send(200, "<html><head><title>Aquatronica Controller System</title></head>"
                                   "<body>Aquatronica</body></html>")
        if APP == "navis" and path == "/apex/n4.zul":
            version = "3.8.25.1" if not VULN else "3.6.11.4"
            return self._send(200, "<html><head><title>Navis N4</title></head><body>"
                                   f"<h2>Navis N4 {version}</h2>Username Password</body></html>")
        if APP == "ictbroadcast" and path == "/login.php":
            if VARIANT == "slow":
                time.sleep(5.5)
            m = re.search(r"BROADCAST=`sleep\$\{IFS\}(\d+)`", self.headers.get("Cookie") or "")
            if VULN and m:
                time.sleep(min(int(m.group(1)), 10))
            return self._send(200, "<html><head><title>ICTBroadcast[User :: Login]</title></head></html>",
                              headers=[("Set-Cookie", "BROADCAST=e7e67a88d6b2841b; path=/")])
        prefix = "/sysaid" if VARIANT == "sysaid_sub" else ""
        if APP == "sysaid" and path == prefix + "/Login.jsp":
            version = "23.3.40" if VULN else "24.4.60"
            return self._send(200, "<html><head><title>SysAid Help Desk Software</title>"
                                   f'<link rel="stylesheet" href="css/master.css?v{version}">'
                                   "</head><body>SysAid Login</body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        path = self.path.split("?")[0]
        body = self._body()
        if APP == "aquatronica" and path == "/tcp.php":
            if "command=WS_GET_NETWORK_CFG" in body and VULN:
                return self._send(200, "<tcp><WEB_PASSWORD pwd=&quot;mock-secret&quot;/></tcp>", "text/xml")
            return self._send(403, "Forbidden")
        prefix = "/sysaid" if VARIANT == "sysaid_sub" else ""
        if APP == "sysaid" and path in (prefix + "/mdm/checkin", prefix + "/mdm/serverurl"):
            m = re.search(r'SYSTEM "(http://[^"]+)"', body)
            if VULN and m:
                try:
                    urllib.request.urlopen(m.group(1), timeout=5).read()
                except OSError:
                    pass
            return self._send(200, "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
