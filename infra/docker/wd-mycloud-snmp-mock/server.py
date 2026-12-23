#!/usr/bin/env python3
"""WD My Cloud login page and SNMP management CGI.

WDSNMP_MODE:    vuln (OS 3: anonymous CGI) | patched (CGI refuses without a session)
WDSNMP_VARIANT: "" | allxml (answers XML to every command) | other (XML CGI on a site that is not My Cloud)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("WDSNMP_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WDSNMP_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":
            logo = "Welcome" if VARIANT == "other" else '<div style="background:url(/web/images/logo_WDMyCloud.png)"></div>'
            return self._send(200, "<html>%s</html>" % logo)
        if self.path.startswith("/cgi-bin/snmp_mgr.cgi?"):
            if not VULN:
                return self._send(403, "Forbidden")
            if VARIANT == "allxml" or self.path.endswith("cmd=cgi_get_SNMP_v3_info"):
                return self._send(200, "<config></config>", "text/xml")
            # an unknown command prints no CGI header, which Apache turns into an error
            return self._send(500, "Internal Server Error")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
