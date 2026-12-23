#!/usr/bin/env python3
# Mock for CVE-2026-34381 (Admidio 5.0.x adm_my_files .htaccess ignored), modelled on admidio/admidio 5.0.7 and 5.0.8.
# ADMIDIO_MODE: vuln (listing + placeholder served), nolisting (listing off), patched (403),
#   other (another product with the same open folders), catchall (every path answers the placeholder, a tarpit).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ADMIDIO_MODE", "patched")
DIR = os.environ.get("ADMIDIO_DIR", "")
LOGIN = "<html><!-- (c) The Admidio Team - https://www.admidio.org --><head><title>Login</title></head><body class=\"admidio\"></body></html>"
INDEX = "<!DOCTYPE html>\n<html>\n<head>\n    <title>403 Forbidden</title>\n</head>\n<body>\n    <h1>403 Forbidden</h1>\n</body>\n</html>\n"
LISTING = "<html>\n <head>\n  <title>Index of %s/adm_my_files/mail_templates</title>\n </head>\n <body></body></html>\n" % DIR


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
        path = urlsplit(self.path).path
        if MODE == "catchall":
            return self._send(200, LOGIN + LISTING + INDEX)
        if not path.startswith(DIR + "/"):
            return self._send(404, "Not found")
        path = path[len(DIR):]
        if path == "/system/login.php":
            return self._send(200, "<html><body>Sign in</body></html>" if MODE == "other" else LOGIN)
        if not path.startswith("/adm_my_files/"):
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(403, "<title>403 Forbidden</title>")
        if path == "/adm_my_files/mail_templates/" and MODE != "nolisting":
            return self._send(200, LISTING)
        if path == "/adm_my_files/index.html":
            return self._send(200, INDEX)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
