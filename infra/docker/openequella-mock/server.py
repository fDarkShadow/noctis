#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("OEQ_MODE", "patched") == "vuln"
# "institution": served under /inst. "relative": same, with relative asset links under <base href>. "everywhere": passwd for every icon. "other": another application.
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = "/inst" if VARIANT in ("institution", "relative") else ""
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VARIANT == "relative" and self.path == "/logon.do":
            self._send(200, '<html><head><base href="http://mock/inst/"><link href="p/r/2025.1.0/com.equella.core/css/a.css">'
                       '</head><body>login</body></html>')
        elif VARIANT != "other" and self.path == "/logon.do":
            self._send(200, '<html><head><base href="http://mock%s/"><link href="%s/p/r/2025.1.0/com.equella.core/css/a.css">'
                       '</head><body>login</body></html>' % (PREFIX, PREFIX))
        elif self.path.startswith(PREFIX + "/icons/") and VARIANT == "everywhere":
            self._send(200, PASSWD, "text/plain")
        elif VULN and self.path == PREFIX + "/icons/file:/etc/passwd":
            self._send(200, PASSWD, "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
