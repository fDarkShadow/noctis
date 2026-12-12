#!/usr/bin/env python3
"""osTicket < 1.9.2 open.php phone number XSS mock (CVE-2014-4744).

OST4744_MODE:
  vuln     a rejected submission redisplays the phone number unencoded
  patched  the phone number is HTML-encoded
  echo     honeypot: every path echoes every request value unencoded, no osTicket form
OST4744_DIR: osTicket folder, default "/upload"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("OST4744_MODE", "patched")
DIR = os.environ.get("OST4744_DIR", "/upload")
SESSION, CSRF, PHONE = "9d8c7b6a5f4e3d2c1b0a", "4a3b2c1d0e9f8a7b6c5d", "f2c4d1a9"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self, phone=""):
        return ("<html><head><meta name=\"csrf_token\" content=\"%s\" /></head><body><h1>Open a New Ticket</h1>"
                "<form id=\"ticketForm\" method=\"post\" action=\"open.php\">"
                "<input type=\"hidden\" name=\"a\" value=\"open\">"
                "<label for=\"%s\" class=\"\">Phone Number:</label>"
                "<input type=\"text\" name=\"%s\" value=\"%s\"/> Ext: "
                "<input type=\"text\" name=\"%s-ext\" value=\"\" size=\"5\"/></form>"
                "<a id=\"poweredBy\">Helpdesk software - powered by osTicket</a></body></html>"
                % (CSRF, PHONE, PHONE, phone, PHONE))

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % parts.query)
        elif parts.path == DIR + "/open.php":
            self._send(200, self._form(), [("Set-Cookie", "OSTSESSID=%s; path=/; HttpOnly" % SESSION)])
        else:
            self._send(404, "Not found")

    def do_POST(self):
        parts = urlsplit(self.path)
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = dict(parse_qsl(self.rfile.read(n).decode(), keep_blank_values=True)) if n else {}
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(form.values()))
            return
        if parts.path != DIR + "/open.php":
            self._send(404, "Not found")
            return
        if "OSTSESSID=" + SESSION not in (self.headers.get("Cookie") or "") or form.get("__CSRFToken__") != CSRF:
            self._send(403, "<html><body>Access denied</body></html>")
            return
        phone = form.get(PHONE, "")
        if MODE != "vuln":
            phone = html.escape(phone)
        self._send(200, self._form(phone))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
