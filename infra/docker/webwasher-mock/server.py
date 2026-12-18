#!/usr/bin/env python3
"""WebWasher configuration server error page mock.

WW_MODE:
  vuln     the error page names WebWasher 4.4.1 Build 1612
  old      the error page names WebWasher 3.2 (vulnerable range)
  patched  the error page names WebWasher 4.4.1 Build 1613
  other    another product page naming a vulnerable-looking version without the WebWasher title
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WW_MODE", "patched")
VERS = {"vuln": "4.4.1 Build 1612", "old": "3.2", "patched": "4.4.1 Build 1613", "other": "4.4.1 Build 1612"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        title = "Other proxy" if MODE == "other" else "WebWasher - 404 Not Found"
        body = ("<html><head><title>%s</title></head><body><h1>Not Found</h1>"
                "<p>generated Mon, 01 Jan 2007 00:00:00 by proxy (WebWasher %s)</p></body></html>"
                % (title, VERS.get(MODE, VERS["patched"]))).encode()
        self.send_response(404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
