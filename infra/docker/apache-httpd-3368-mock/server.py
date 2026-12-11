#!/usr/bin/env python3
# Mock for CVE-2011-3368 / CVE-2011-4317 — Apache httpd reverse proxy where a
# request URI starting with "@" is glued to the backend authority.
#
# APACHE_MODE
#   vuln    : "GET @host" → 502 Proxy Error "DNS lookup failure for: host".
#   patched : "GET @host" → 400 Bad Request.
#   generic : every "@" request → bare 502 Bad Gateway that never names the
#             host (a gateway error page) — must NOT be reported.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("APACHE_MODE", "patched")
SERVER = "Apache/2.2.17 (Unix)" if MODE != "patched" else "Apache/2.2.22 (Unix)"

HOME = "<html><head><title>Home</title></head><body><h1>It works!</h1></body></html>\r\n"
BAD = "<html><head><title>400 Bad Request</title></head><body><h1>Bad Request</h1></body></html>\r\n"
GW = "<html><head><title>502 Bad Gateway</title></head><body><h1>Bad Gateway</h1></body></html>\r\n"
PROXY = ("<html><head><title>502 Proxy Error</title></head><body><h1>Proxy Error</h1>"
         "<p>The proxy server received an invalid response from an upstream server.<br />"
         "The proxy server could not handle the request <em><a href=\"/\">GET&nbsp;/</a></em>.<p>"
         "Reason: <strong>DNS lookup failure for: %s</strong></p><p></p></body></html>\r\n")


class Handler(BaseHTTPRequestHandler):
    sys_version = ""
    server_version = SERVER

    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=iso-8859-1")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # Route on the request line: the URI is not an absolute path.
        target = self.requestline.split(" ")[1] if " " in self.requestline else self.path
        if target.startswith("@"):
            host = re.split(r"[:/?]", target[1:])[0]
            if MODE == "vuln" and re.fullmatch(r"[A-Za-z0-9.-]+", host):
                return self._send(502, PROXY % host)
            if MODE == "generic":
                return self._send(502, GW)
            return self._send(400, BAD)
        return self._send(200, HOME)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
