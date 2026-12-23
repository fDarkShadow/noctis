#!/usr/bin/env python3
# Mock for phpMyFAQ < 2.6.9: index.php prints the PATH_INFO inside the search form action (reflected XSS).
#
# PMFAQ_MODE
#   vuln    : the path info is printed unescaped inside the form action attribute.
#   patched : the path info is HTML-escaped.
#   echo    : every path prints the requested URL unescaped, with the phpMyFAQ marker (control must catch it).
# PMFAQ_DIR  install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("PMFAQ_MODE", "patched")
DIR = os.environ.get("PMFAQ_DIR", "")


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

    @staticmethod
    def _page(action):
        return ("<html><head><meta name=\"application-name\" content=\"phpMyFAQ 2.6.8\"></head><body>"
                "<form action=\"%s\" method=\"post\"><input name=\"search\"></form>"
                "Powered by phpMyFAQ</body></html>" % action)

    def do_GET(self):
        if self.headers.get("User-Agent") is None:
            # Real phpMyFAQ 3.1+ fails with a TypeError on such a request.
            return self._send(500, "Internal Server Error")
        url = unquote(self.path)
        if MODE == "echo":
            return self._send(200, self._page(url))
        base = DIR + "/index.php"
        if url != base and not url.startswith(base + "/"):
            return self._send(404, "<html><body>Not found</body></html>")
        extra = url[len(base):]
        shown = extra if MODE == "vuln" else html.escape(extra)
        self._send(200, self._page(base + shown))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
