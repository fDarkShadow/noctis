#!/usr/bin/env python3
# CVE-2026-71960. LuCI login footer of a Cudy router. CUDY_HW / CUDY_FW override the mode defaults.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("CUDY_MODE", "patched") == "vuln"
VARIANT = os.environ.get("CUDY_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/cgi-bin/luci"):
            hw = os.environ.get("CUDY_HW", "WR3000 V2.0")
            fw = os.environ.get("CUDY_FW", "2.4.15-20251030-114751" if VULN else "2.5.24-20260727-122111")
            vendor = "Some Other Vendor" if VARIANT == "other" else "Shenzhen Cudy Technology Co., Ltd."
            self._send(403, '<html><head><title>Cudy - Login</title></head><body><footer><div>'
                       '<span>Copyright &copy; 2026 %s</span><span>&nbsp;|&nbsp;</span><span>HW: %s</span>'
                       '<span>&nbsp;|&nbsp;</span><span>FW: %s</span></div></footer></body></html>' % (vendor, hw, fw))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
