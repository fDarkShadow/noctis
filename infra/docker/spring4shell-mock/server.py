#!/usr/bin/env python3
"""Mock Spring MVC app on Tomcat — CVE-2022-22965 (Spring4Shell) data binding.

Models what a form-bound handler on / does with class.module.classLoader.*
request parameters (checked against vulhub/spring-webmvc:5.3.17 and the same
WAR with spring-beans 5.3.18):

  vuln     Spring <= 5.3.17 on JDK 9+: the binder resolves the ClassLoader's
           bean properties. A value that fails type conversion on a real
           property (URLs[n] → java.net.URL, DefaultAssertionStatus → boolean)
           is a BindException → Tomcat 400 page. Unknown properties are ignored.
  patched  Spring 5.3.18+: class.module is not bindable, every parameter is
           ignored → 200.
  filter   a front end that rejects any request naming class.module.classLoader
           with 400 (keyword filter, not Spring) — must not be reported.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qsl

from mocklib import serve

MODE = os.environ.get("SPRING_MODE", "patched")
PREFIX = "class.module.classLoader."

PAGE = (b"\n\n\n<html>\n<body>\n<h2>Hello, my name is , I am  years old.</h2>\n"
        b"</body>\n</html>\n")
BAD_REQUEST = (b'<!doctype html><html lang="en"><head><title>HTTP Status 400 '
               b'\xe2\x80\x93 Bad Request</title></head><body><h1>HTTP Status 400 '
               b'\xe2\x80\x93 Bad Request</h1><hr class="line" /><h3>Apache Tomcat/8.5.77</h3>'
               b'</body></html>')


def _binding_fails(params):
    """True when a vulnerable binder would raise a type-mismatch BindException."""
    for key, value in params:
        if not key.startswith(PREFIX):
            continue
        prop = key[len(PREFIX):]
        if prop.startswith("URLs[") and prop.endswith("]"):
            if "://" not in value and not value.startswith(("file:", "jar:")):
                return True
        elif prop == "DefaultAssertionStatus":
            if value.lower() not in ("true", "false", "on", "off", "yes", "no", "1", "0"):
                return True
    return False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html;charset=UTF-8"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, body=""):
        url = urlsplit(self.path)
        if url.path != "/":
            self._send(404, b"Not Found", "text/plain")
            return
        params = parse_qsl(url.query, keep_blank_values=True)
        params += parse_qsl(body, keep_blank_values=True)
        if MODE == "filter" and any(PREFIX in k for k, _ in params):
            self._send(400, BAD_REQUEST)
        elif MODE == "vuln" and _binding_fails(params):
            self._send(400, BAD_REQUEST)
        else:
            self._send(200, PAGE)

    def do_GET(self):
        self._handle()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        self._handle(self.rfile.read(length).decode("utf-8", "replace") if length else "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
