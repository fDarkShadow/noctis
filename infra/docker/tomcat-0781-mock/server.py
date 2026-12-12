#!/usr/bin/env python3
"""Apache Tomcat examples cal2.jsp mock (CVE-2009-0781).

TOMCAT_0781_MODE:
  vuln       /jsp-examples/cal/cal2.jsp echoes the "time" parameter unescaped
  patched    cal2.jsp echoes the value HTML-escaped (still contains the words test and attack)
  echo       (TN) every request answers 200 and echoes the raw (decoded) request line
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("TOMCAT_0781_MODE", "patched")

NOT_FOUND = ("<html><head><title>Apache Tomcat - Error report</title></head><body>"
             "<h1>HTTP Status 404</h1></body></html>")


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
        if MODE == "echo":
            # TN: answers every request 200 and echoes the raw (decoded) request line
            return self._send(200, "<html><body><pre>%s</pre></body></html>" % unquote(self.path))
        u = urlsplit(self.path)
        if u.path != "/jsp-examples/cal/cal2.jsp":
            self._send(404, NOT_FOUND)
            return
        t = parse_qs(u.query).get("time", [""])[0]
        if MODE == "vuln":
            val = t
        elif MODE == "patched":
            val = html.escape(t)
        else:
            self._send(404, NOT_FOUND)
            return
        self._send(200, "<html><body><h1>Calendar</h1><p>Time: " + val + "</p></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
