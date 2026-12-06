#!/usr/bin/env python3
"""Apache OpenMeetings mock — CVE-2016-3089 (/openmeetings/swf?swf= reflected XSS).

OPENMEETINGS_MODE:
  vuln     the swf value is printed raw in the page text
  patched  the swf value is HTML-escaped
  static   value escaped, but the page always carries a fixed
           <script>alert(document.cookie)</script> (must stay clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("OPENMEETINGS_MODE", "patched")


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
        u = urlsplit(self.path)
        if u.path == "/openmeetings/swf":
            val = parse_qs(u.query).get("swf", [""])[0]
            shown = val if MODE == "vuln" else html.escape(val)
            extra = "<script>alert(document.cookie)</script>" if MODE == "static" else ""
            self._send(200, "<html><body><h1>OpenMeetings</h1><span>Timezone</span>"
                            "<div>%s</div>%s</body></html>" % (shown, extra))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
