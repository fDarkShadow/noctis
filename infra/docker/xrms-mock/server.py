#!/usr/bin/env python3
import os
from html import escape
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("XRMS_MODE", "patched") == "vuln"
DIR = os.environ.get("XRMS_DIR", "/xrms")

# page -> reflected parameter
PARAMS = {
    "/login.php": "target",
    "/activities/some.php": "title",
    "/contacts/some.php": "last_name",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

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
        if not u.path.startswith(DIR + "/"):
            return self._send(404, "<html><body>404 Not Found</body></html>")
        page = u.path[len(DIR):]
        if page in PARAMS:
            v = parse_qs(u.query).get(PARAMS[page], [""])[0]
            shown = v if VULN_MODE else escape(v)
            self._send(200, "<html><head><title>XRMS : XRMS</title></head><body>"
                            "<div id=\"page_header\">XRMS</div><form action=\"login-2.php\">"
                            "<input type=\"hidden\" name=\"target\" value=\"x\">%s</form>"
                            "<a href=\"http://sourceforge.net/projects/xrms/\">XRMS</a>"
                            "</body></html>" % shown)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
