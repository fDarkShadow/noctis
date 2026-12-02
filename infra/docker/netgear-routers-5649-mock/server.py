#!/usr/bin/env python3
"""Mock for CVE-2016-5649 — NETGEAR DGN2200 BSW_cxttongr.htm admin password disclosure.

vuln:    /BSW_cxttongr.htm is served without authentication and embeds the admin
         password (`<b>Success "<password>"`), like DGN2200 firmware <= 1.0.0.50.
patched: /BSW_cxttongr.htm sits behind HTTP Basic auth like every other page (401),
         so the TN is non-trivial (same realm, same path, no leak).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("NETGEAR_DGN_MODE", "patched") == "vuln"
ADMIN_PASSWORD = "Noct1sDgnAdm"

WIZARD_PAGE = (
    "<html>\r\n<head>\r\n<title>Smart Wizard Result</title> \r\n"
    "<meta http-equiv=\"content-type\" content=\"text/html; charset=windows-1252\">\r\n"
    "</head>\r\n<body bgcolor=\"#ffffff\">\r\n<form>\r\n<table border=\"0\" width=\"100%\">\r\n"
    "<tr><td colspan=\"2\"><h1>Smart Wizard Result</h1></td></tr>\r\n"
    "<tr><td colspan=\"2\">Your wired connection to the Internet is working!</td></tr>\r\n"
    "<tr><td colspan=\"2\"><b>Success \"" + ADMIN_PASSWORD + "\"\r\n</b></td></tr>\r\n"
    "</table>\r\n</form>\r\n</body>\r\n</html>\r\n"
)

UNAUTHORIZED = "<html><head><title>401 Unauthorized</title></head><body><h1>401 Unauthorized</h1></body></html>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str):
            body = body.encode("latin-1")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if VULN_MODE and path == "/BSW_cxttongr.htm":
            self._send(200, WIZARD_PAGE)
        else:
            self._send(401, UNAUTHORIZED,
                       extra=[("WWW-Authenticate", 'Basic realm="NETGEAR DGN2200"')])

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
