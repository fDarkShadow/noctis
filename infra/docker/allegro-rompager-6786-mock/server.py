#!/usr/bin/env python3
"""Allegro RomPager Referer XSS mock (CVE-2013-6786).

ROMPAGER6786_MODE:
  vuln     every unknown object answers 200 with the Referer header printed unencoded
  patched  the Referer is HTML-encoded
  echo     honeypot: prints every request header value unencoded (the witness must suppress it)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ROMPAGER6786_MODE", "patched")
SERVER = "RomPager/4.07 UPnP/1.0" if MODE != "patched" else "RomPager/4.51 UPnP/1.0"


class Handler(BaseHTTPRequestHandler):
    server_version = SERVER
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            vals = " ".join(v for k, v in self.headers.items())
            self._send(200, "<html><body>%s RomPager server</body></html>" % vals)
            return
        ref = self.headers.get("Referer", "")
        if MODE != "vuln":
            ref = html.escape(ref)
        self._send(200, "<html><head><title>Object Not Found</title></head><body><h1>Object Not Found</h1>"
                        "The requested URL was not found on the RomPager server.<p>Return to "
                        "<A HREF=\"%s\">last page</A></p></body></html>" % ref)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
