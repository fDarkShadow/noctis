#!/usr/bin/env python3
"""Non-existent page path disclosure — target for general/404-path-disclosure.

PATHDISC_MODE:
  vuln     404 page names the physical path of the missing page
           (/var/www/html/<name> on Unix; C:\\Inetpub\\wwwroot\\<name> for .asp/.aspx)
  vuln_win same, but every page is reported under C:\\Inetpub\\wwwroot\\<name> (IIS)
  patched  generic 404 page
  echo     200 page that echoes the raw request line and the full URL
           (http://host/<name>): no physical path, must report nothing
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PATHDISC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        name = path.lstrip("/")
        host = self.headers.get("Host", "localhost")
        if MODE in ("vuln", "vuln_win"):
            if MODE == "vuln_win" or name.endswith((".asp", ".aspx")):
                loc = "C:\\Inetpub\\wwwroot\\" + name.replace("/", "\\")
            else:
                loc = "/var/www/html/" + name
            self._send(404, "<html><body><h1>Not Found</h1><p>The requested file %s could not be found.</p></body></html>" % loc)
        elif MODE == "echo":
            self._send(200, "<pre>%s\nURL: http://%s%s\nURL: http://www.example.com%s\nURL: http://app.corp.local%s\nPath: %s</pre>" % (self.requestline, host, path, path, path, path))
        else:
            self._send(404, "<html><body><h1>Not Found</h1><p>The requested URL was not found.</p></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
