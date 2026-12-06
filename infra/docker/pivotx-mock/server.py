#!/usr/bin/env python3
"""PivotX (PHP weblog) mock — index.php page with a contact form whose action is built
from PHP_SELF (CVE-2015-5456) and the generator meta tag carrying the version
(CVE-2015-5457 / CVE-2015-5458 version check, fixed in 2.3.11).

Environment:
  PIVOTX_MODE     vuln (version 2.3.10, PATH_INFO echoed unescaped in the form action)
                  | patched (version 2.3.11, PATH_INFO HTML-escaped)
  PIVOTX_VERSION  overrides the version in the generator meta tag
  PIVOTX_DIR      install path ("/pivotx" by default, "" = web root)
  PIVOTX_PAGE     default | decoy
                    decoy: not PivotX — a reflector that echoes the whole request path
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("PIVOTX_MODE", "patched")
VERSION = os.environ.get("PIVOTX_VERSION") or ("2.3.10" if MODE == "vuln" else "2.3.11")
DIR = os.environ.get("PIVOTX_DIR", "/pivotx").rstrip("/")
PAGE = os.environ.get("PIVOTX_PAGE", "default")


def page(path_info):
    self_url = DIR + "/index.php" + path_info
    if MODE != "vuln":
        self_url = html.escape(self_url, quote=True)
    return ("<!DOCTYPE html>\n<html>\n<head>\n"
            "<meta name=\"generator\" content=\"PivotX - %s - http://www.pivotx.net/\" />\n"
            "<title>My PivotX weblog</title>\n</head>\n<body>\n"
            "<h1>Contact</h1>\n<form method=\"post\" action=\"%s?page=page&amp;uid=3\">\n"
            "<input type=\"text\" name=\"name\" /><input type=\"submit\" value=\"Send\" />\n"
            "</form>\n<p>Powered by PivotX</p>\n</body>\n</html>\n" % (VERSION, self_url))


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
        raw = self.path.split("?", 1)[0]
        if PAGE == "decoy":
            self._send(200, "<html><body>You requested: %s</body></html>" % unquote(raw))
            return
        m = re.match(re.escape(DIR) + r"/index\.php(/.*)?$", raw)
        if m:
            self._send(200, page(unquote(m.group(1) or "")))
        else:
            self._send(404, "<html><body><h1>Not found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
