#!/usr/bin/env python3
"""Dolibarr document.php mock for CVE-2026-89013.

DOLI_MODE: vuln (hashp=shared reaches the file lookup), patched (access denied), other (not Dolibarr),
catchall (every request answers the lookup line). DOLI_LANG=fr translates the lookup message.
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DOLI_MODE", "patched")
MISSING = "Le fichier  n'existe pas" if os.environ.get("DOLI_LANG") == "fr" else "File  does not exist"
LOGIN = ('<html><head><meta name="author" content="Dolibarr Development Team"><title>Login @ %s</title></head>'
         '<body><form><input name="username"><input type="password" name="password"></form></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        name = query.get("file", [""])[0]
        if MODE == "other":
            return self._send(200, "<html><body>Welcome</body></html>")
        if MODE == "catchall":
            return self._send(200, "%s : %s" % (MISSING, name))
        if url.path != "/document.php":
            return self._send(404, "Not found")
        if query.get("hashp") != ["shared"]:
            return self._send(200, LOGIN % ("23.0.4" if MODE == "vuln" else "24.0.1"))
        if MODE == "vuln":
            return self._send(200, "%s : %s" % (MISSING, name))
        self._send(200, "<div class=\"error\">Access denied.</div>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
