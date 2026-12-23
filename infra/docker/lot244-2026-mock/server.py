#!/usr/bin/env python3
"""Mock for CVE-2026-121684, -107904, -130841, -130860 and -130867.

LOT244_APP: soledad | efu | lovelace | flagr | greaterwms
LOT244_MODE: vuln | patched | catchall (every path returns passwd) | noauth (Flagr without auth)
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

APP = os.environ.get("LOT244_APP", "soledad")
MODE = os.environ.get("LOT244_MODE", "patched")
VULN = MODE == "vuln"
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
TITLES = {
    "lovelace": "<!DOCTYPE html><html><head><title>ioBroker</title></head><body><home-assistant></home-assistant></body></html>",
    "greaterwms": "<!DOCTYPE html><html><head><title>GreaterWMS--Open Source Warehouse Management System</title></head><body></body></html>",
}
PREFIX = {"lovelace": "/cards/_static_/", "greaterwms": "/css/"}


def efu_page():
    token = "" if VULN else '<input type="hidden" name="0123456789abcdef0123456789abcdef" value="1">'
    return (
        '<!DOCTYPE html><html><head><meta name="generator" content="Joomla! - Open Source Content Management">'
        '<link href="/media/mod_easyfileuploader/css/styles.css" rel="stylesheet"></head><body>'
        '<form action="/" method="post"><input type="hidden" name="%s" value="1"></form>'
        '<div class=""><form enctype="multipart/form-data" action="http://site/upload" method="post">%s'
        'File:<br /><input type="file" name="fileToUpload[]" id="fileToUpload[]" style="margin-top:1px; margin-bottom:1px;" />'
        '<input class="btn" type="submit" name="submit" value="Upload" /></form></div></body></html>'
    ) % ("f" * 32, token)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _flagr(self, path, method):
        basic = [("WWW-Authenticate", 'Basic realm="you shall not pass"')]
        open_flags = MODE == "noauth" or (VULN and path.startswith("/api/v1/flags"))
        if MODE != "noauth" and not open_flags:
            return self._send(401, "Not authorized", "text/plain", basic)
        if path == "/api/v1/tags":
            return self._send(200, "[]", "application/json")
        if path == "/api/v1/flags" and method == "GET":
            return self._send(200, '[{"id":1,"key":"k","description":"demo"}]', "application/json")
        if path == "/api/v1/flags" and method == "POST":
            return self._send(422, '{"code":602,"message":"description in body is required"}', "application/json")
        self._send(404, "Not found")

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "catchall":
            if path == "/":
                return self._send(200, TITLES.get(APP, ""))
            return self._send(200, PASSWD, "text/plain")
        if APP == "flagr":
            return self._flagr(path, "GET")
        if APP == "soledad":
            if path == "/wp-content/themes/soledad/style.css":
                return self._send(200, "/*\nTheme Name: Soledad\nAuthor: PenciDesign\nVersion: %s\n*/\n" % ("8.7.7" if VULN else "8.7.8"), "text/css")
        elif APP == "efu":
            if path == "/":
                return self._send(200, efu_page())
        else:
            if path == "/":
                return self._send(200, TITLES[APP])
            prefix = PREFIX[APP]
            if VULN and path.startswith(prefix):
                target = posixpath.normpath("/srv/app/static" + "/" + unquote(path[len(prefix):]))
                if target == "/etc/passwd":
                    return self._send(200, PASSWD)
            return self._send(404, "File not found")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        if APP == "flagr":
            return self._flagr(urlsplit(self.path).path, "POST")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
