#!/usr/bin/env python3
# Mock for MyBB tags.php?tag= reflected XSS.
#
# MYBB_MODE
#   vuln    : the tag parameter is printed unescaped inside an input attribute.
#   patched : the tag parameter is HTML-escaped.
#   echo    : every path prints every query value unescaped, with no MyBB marker.
#   other   : no MyBB credit in the page, otherwise vuln behaviour.
# MYBB_DIR  install folder, default "/mybb" ("" = web root); other paths answer 404 (echo answers everywhere).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("MYBB_MODE", "patched")
DIR = os.environ.get("MYBB_DIR", "/mybb")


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
        parts = urlsplit(self.path)
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % " ".join(q.values()))
        if parts.path != DIR + "/tags.php":
            return self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        v = q.get("tag", "")
        shown = v if MODE in ("vuln", "other") else html.escape(v)
        credit = "" if MODE == "other" else "<div id=\"footer\">Powered By <a href=\"http://www.mybb.com\">MyBB</a></div>"
        self._send(200, "<html><head><title>Tags</title></head><body><form><input name=\"tag\" value=\"%s\"></form>%s</body></html>" % (shown, credit))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
