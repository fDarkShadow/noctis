#!/usr/bin/env python3
# Apache httpd + mod_jk mock for CVE-2018-11759.
# httpd denies the status workers (/jkstatus, /manager.jk) with 403. In vuln
# mode (mod_jk <= 1.2.44) a trailing ';' path parameter escapes the <Location>
# block and the request is still routed to the status worker, which renders
# the JK Status Manager page. Patched (>= 1.2.46): the ';' variant is denied too.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve   # provided by noctis/py-mock-base

VULN_MODE = os.environ.get("TOMCAT_JK_MODE", "patched") == "vuln"

STATUS_WORKERS = ("/jkstatus", "/manager.jk")

FORBIDDEN = (
    "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n"
    "<title>403 Forbidden</title>\n</head><body>\n<h1>Forbidden</h1>\n"
    "<p>You don't have permission to access this resource.</p>\n</body></html>\n"
)

STATUS_PAGE = (
    "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n<html><head>"
    "<title>JK Status Manager</title></head>\n<body>\n"
    "<h1>JK Status Manager for 127.0.0.1:80</h1>\n"
    "<table><tr><th>Server Version:</th><td>Apache/2.4.29 (Ubuntu) mod_jk/1.2.43</td></tr>"
    "<tr><th>JK Version:</th><td>mod_jk/1.2.43</td></tr></table>\n"
    "<h2>Listing AJP Worker \"ajp13_worker\"</h2>\n</body></html>\n"
)


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.29 (Ubuntu)"
    sys_version = ""

    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=iso-8859-1"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in STATUS_WORKERS:
            self._send(403, FORBIDDEN)
        elif any(path.startswith(w + ";") for w in STATUS_WORKERS):
            if VULN_MODE:
                self._send(200, STATUS_PAGE)
            else:
                self._send(403, FORBIDDEN)
        elif path == "/":
            self._send(200, "<html><body><h1>It works!</h1></body></html>\n")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>\n")

    def do_HEAD(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
