#!/usr/bin/env python3
"""jDownloads mock — /joomla/index.php?option=com_jdownloads page and the search.result POST.

JDL_MODE:
  vuln     jdsearchtext is printed raw
  patched  jdsearchtext is HTML-escaped
  always   every request returns a page mirroring the raw request line and body (echo/honeypot, must stay clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus

from mocklib import serve

MODE = os.environ.get("JDL_MODE", "patched")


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
        if MODE == "always":
            return self._send(200, "<html><body>%s</body></html>" % self.path)
        if self.path.startswith("/joomla/index.php?option=com_jdownloads") and "task=" not in self.path:
            return self._send(200, "<html><body>jdownloads</body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        data = self.rfile.read(n).decode("utf-8", "replace")
        if MODE == "always":
            return self._send(200, "<html><body>%s %s</body></html>" % (self.path, data))
        if self.path.startswith("/joomla/index.php?option=com_jdownloads") and "task=search.result" in self.path:
            v = ""
            for kv in data.split("&"):
                if kv.startswith("jdsearchtext="):
                    v = unquote_plus(kv[13:])
            if MODE != "vuln":
                v = html.escape(v)
            return self._send(200, "<html><body>jdownloads results for: %s</body></html>" % v)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
