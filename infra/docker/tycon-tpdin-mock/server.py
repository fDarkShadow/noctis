#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# System page of the switch board. vuln: firmware 3.1.1 without login; patched: 401 challenge.
# MOCK_VARIANT=fixed-guest: 3.2.1 with the page open to guests; "other": another device.
VULN = os.environ.get("TPDIN_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


def page(version, name):
    return ("<html><head><title>System</title></head><body>\n<script>\nvar ver = '%s';\n"
            'document.getElementById("url").download = "%s" + ver + "_config.hex";\n</script></body></html>\n'
            % (version, name))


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
        if self.path != "/system.htm":
            self._send(404, "Not found")
        elif VARIANT == "other":
            self._send(200, page("3.1.1", "OTHER_V"))
        elif VARIANT == "fixed-guest":
            self._send(200, page("3.2.1", "TPDIN-SC48-20_V"))
        elif VULN:
            self._send(200, page("3.1.1", "TPDIN-SC48-20_V"))
        else:
            self._send(401, "401 Unauthorized: Password required")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
