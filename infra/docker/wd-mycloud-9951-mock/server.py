#!/usr/bin/env python3
# Mock for Western Digital My Cloud — CVE-2019-9951, unauthenticated access to
# /web/jquery/uploader/uploadify.php.
#
# Modes (WDMYCLOUD9951_MODE env):
#   vuln     — the script runs without a session: HTTP 200, body
#              {"success":false} (no file in the request). EX2 Ultra 2.31.149
#              reply shape.
#   warning  — same, but a PHP session_start() warning is printed before the
#              JSON (My Cloud Mirror 2.11.178 reply shape).
#   patched  — fixed firmware (2.31.174+): 403 Forbidden for the script.
#   catchall — not a My Cloud: every path answers 200 {"success":false}
#              (the feed's control must suppress the finding).
#
# Nothing is stored or executed.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("WDMYCLOUD9951_MODE", "patched")
SCRIPT = "/web/jquery/uploader/uploadify.php"
FAIL = '{"success":false}'
WARNING = (
    "<br />\n<b>Warning</b>:  session_start(): Cannot send session cache limiter - headers "
    "already sent (output started at /usr/local/modules/web/pages/jquery/uploader/uploadify.php:3) "
    "in <b>/usr/local/modules/web/pages/jquery/uploader/uploadify.php</b> on line <b>3</b><br />\n"
)
FORBIDDEN = (
    "<html>\n<head><title>403 Forbidden</title></head>\n<body>\n"
    "<center><h1>403 Forbidden</h1></center>\n</body>\n</html>\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "catchall":
            self._send(200, FAIL)
        elif path != SCRIPT:
            self._send(404, "Not found", "text/plain")
        elif MODE == "vuln":
            self._send(200, FAIL)
        elif MODE == "warning":
            self._send(200, WARNING + FAIL)
        else:
            self._send(403, FORBIDDEN)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
