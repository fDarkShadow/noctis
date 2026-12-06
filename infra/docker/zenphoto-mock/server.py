#!/usr/bin/env python3
"""ZENphoto 1.4.x mock — viewer_size_image cookie eval injection (CVE-2012-0993).

vuln:    the image page evals the viewer_size_image_saved cookie (the plugin is on).
patched: the cookie is ignored (fixed release / plugin disabled).
Gallery at /zenphoto/ with rewritten URLs; "/" is a 404.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

VULN_MODE = os.environ.get("ZENPHOTO_MODE", "patched") == "vuln"
BASE = "/zenphoto"

NAV = ('<a href="%s/page/archive/">Archive</a> <a href="%s/news/">News</a> '
       '<a href="%s/">Home</a> ' % (BASE, BASE, BASE))
FOOT = '<p>Powered by <a href="http://www.zenphoto.org">Zenphoto</a></p>'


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
        path = urlsplit(self.path).path
        if path == BASE + "/":
            self._send(200, "<html><body>" + NAV +
                       '<a href="%s/summer/">Summer</a>' % BASE + FOOT + "</body></html>")
        elif path == BASE + "/summer/":
            self._send(200, "<html><body>" + NAV +
                       '<a href="%s/summer/beach.jpg.php">beach</a>' % BASE + FOOT + "</body></html>")
        elif path == BASE + "/summer/beach.jpg.php":
            extra = ""
            m = re.match(r"^print\((\d+)\*(\d+)\)$", self._cookie("viewer_size_image_saved"))
            if VULN_MODE and m:
                extra = str(int(m.group(1)) * int(m.group(2)))
            self._send(200, "<html><body>" + extra + "<h1>beach</h1>" + FOOT + "</body></html>")
        else:
            self._send(404, "Not found")

    def _cookie(self, name):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return v
        return ""

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
