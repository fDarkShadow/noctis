#!/usr/bin/env python3
import os
from html import escape
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("HABARI_MODE", "patched") == "vuln"

HOME = ("<html><head><title>My Habari</title>"
        "<meta name=\"generator\" content=\"Habari 0.6.5\"></head>"
        "<body><h1>My Habari</h1></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if u.path in ("/", "/index.php"):
            self._send(200, HOME)
        elif u.path == "/system/admin/dash_status.php":
            v = q.get("status_data[1]", [""])[0]
            self._send(200, "<div class=\"status\">%s</div>" % (v if VULN_MODE else escape(v)))
        elif u.path == "/system/admin/dash_additem.php":
            v = q.get("additem_form", [""])[0]
            self._send(200, "<form>%s</form>" % (v if VULN_MODE else escape(v)))
        elif u.path in ("/system/admin/header.php", "/system/admin/comments_items.php"):
            if VULN_MODE:
                f = u.path.rsplit("/", 1)[1]
                self._send(200,
                    "<br />\n<b>Fatal error</b>:  Call to a member function "
                    "get_theme() on a non-object in <b>/var/www/habari/system/admin/%s"
                    "</b> on line <b>3</b><br />\n" % f)
            else:
                self._send(200, "")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
