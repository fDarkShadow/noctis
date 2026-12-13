#!/usr/bin/env python3
"""elproLOG MONITOR-WebAccess sensorview.php mock (no CVE).

GET <dir>/sensorview.php[?data=<value>]   page title ">elproLOG MONITOR-WebAccess<", data echoed into the page

ELP_MODE:
  vuln     data is printed unencoded
  patched  data is HTML-escaped
  echo     honeypot: every path prints every query value unencoded (no product title)
ELP_DIR: application folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ELP_MODE", "patched")
DIR = os.environ.get("ELP_DIR", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        params = dict(parse_qsl(u.query, keep_blank_values=True))
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
        if u.path != DIR + "/sensorview.php":
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        data = params.get("data", "")
        if MODE != "vuln":
            data = html.escape(data)
        self._send(200, "<html><head><title>>elproLOG MONITOR-WebAccess<</title></head><body>"
                        "<h1>Sensor view</h1><p>%s</p></body></html>" % data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
