#!/usr/bin/env python3
"""DataGear home page and HTTP data set preview, as answered by 5.5.0 (vuln) and 6.0.0."""
import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DATAGEAR_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html;charset=UTF-8", location=None):
        body = body.encode()
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            self._send(200, "<title>Welcome</title>")
        elif self.path == "/":
            self._send(200, '<meta name="keywords" content="datagear.tech">'
                            '<link href="/favicon.ico?v=5.5.0" rel="shortcut icon">')
        else:
            self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/dataSet/preview/Http" or MODE == "other":
            self._send(404, "Not found")
            return
        if MODE == "patched":
            self._send(302, "", location="/login")
            return
        try:
            uri = json.loads(raw)["dataSet"]["uri"]
        except (ValueError, KeyError, TypeError):
            self._send(400, "{}", "application/json")
            return
        # The only outbound requests a test needs: the OOB callback (plain http).
        error = "Connect to %s failed: Connection refused" % uri.rsplit("/", 1)[0]
        error = error.replace(" failed", " [/127.0.0.1] failed")
        if not uri.startswith("http://127.0.0.1:1/") and uri.startswith("http://"):
            try:
                urllib.request.urlopen(uri, timeout=5).read(1024)
            except OSError:
                pass
        self._send(400, json.dumps({
            "type": "FAIL", "code": "error.DataSetSourceParseException",
            "message": error, "data": "URI:\n" + uri}), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
