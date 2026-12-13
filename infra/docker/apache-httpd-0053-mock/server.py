#!/usr/bin/env python3
"""Apache httpd oversized-header echo mock (CVE-2012-0053).

APACHE_MODE:
  vuln     header lines over 8190 bytes -> 400 whose body quotes the header (httpd 2.2.0 - 2.2.21)
  patched  same 400 and message, the header line is not quoted (httpd 2.2.22+)
  echo     decoy: 400 quoting the header, but without the Apache message
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("APACHE_MODE", "patched")
LIMIT = 8190


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.2.21 (Unix)"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, reason):
        body = body.encode()
        self.send_response(code, reason)
        self.send_header("Content-Type", "text/html; charset=iso-8859-1")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        cookie = self.headers.get("Cookie", "")
        if len("Cookie: " + cookie) > LIMIT:
            if MODE == "vuln":
                text = ("<p>Size of a request header field exceeds server limit.<br />\n<pre>\n"
                        "Cookie: %s\n</pre>\n</p>" % cookie)
            elif MODE == "patched":
                text = "<p>Size of a request header field exceeds server limit.<br />\n<pre>\nCookie\n</pre>\n</p>"
            else:
                text = "<p>Bad request:<pre>Cookie: %s</pre></p>" % cookie
            self._send(400, "<html><head><title>400 Bad Request</title></head><body><h1>Bad Request</h1>"
                            "<p>Your browser sent a request that this server could not understand.<br />\n"
                            "</p>%s</body></html>" % text, "Bad Request")
        else:
            self._send(200, "<html><body><h1>It works!</h1></body></html>", "OK")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
