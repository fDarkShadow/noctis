#!/usr/bin/env python3
# Horilla media handling. vuln: release 1.3 (django.views.static.serve);
# patched: 1.3.1 (protected_media view); debug_off: 1.3 with DEBUG=False;
# other: a catch-all site that is not Horilla.
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("HORILLA_MODE", "patched")

LOGIN = """<!DOCTYPE html><html><head><title>Login - Horilla Dashboard</title></head>
<body><input type="text" placeholder="e.g. adam.luis@horilla.com" />
<img src="/static/images/ui/auth-logo.png" alt="Horilla"></body></html>"""


def debug_404(path, view, message):
    return ("<!DOCTYPE html><html><body><h1>Page not found <span>(404)</span></h1>"
            "<pre class=\"exception_value\">%s</pre><table><tr><th>Request URL:</th><td>%s</td></tr>"
            "<tr><th>Raised by:</th><td>%s</td></tr></table></body></html>"
            % (escape(message), escape(path), view))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            self._send(404, debug_404(self.path, "django.views.static.serve",
                                      "\u201c/srv/app" + self.path + "\u201d does not exist"))
        elif self.path == "/login/":
            self._send(200, LOGIN)
        elif self.path.startswith("/media/"):
            if MODE == "vuln":
                self._send(404, debug_404(self.path, "django.views.static.serve",
                                          "\u201c/app" + self.path + "\u201d does not exist"))
            elif MODE == "patched":
                self._send(404, debug_404(self.path, "base.views.protected_media", "File not found"))
            else:
                self._send(404, "<h1>Not Found</h1><p>The requested resource was not found on this server.</p>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
