#!/usr/bin/env python3
# zhimengzhe iBarn: html/pay.php (CVE-2024-38469), own.php share page (CVE-2024-38470), file list (CVE-2024-37625)
# and offer page (CVE-2024-26471), answered like the file list.
# IBARN_MODE: vuln encodes < > & only (ENT_NOQUOTES), patched also encodes quotes.
# IBARN_VARIANT: other = the same reflection on a page that is not iBarn; php8 = the page stops before the field.
# IBARN_PREFIX: directory the application lives under.
# IBARN_SHARE: "none" = no public share exists.
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("IBARN_MODE", "patched")
VARIANT = os.environ.get("IBARN_VARIANT", "")
PREFIX = os.environ.get("IBARN_PREFIX", "")
SHARE = os.environ.get("IBARN_SHARE", "3")
USER, PASSWORD = "noctis", "s3cret pass&"
COOKIES = ["OS_SSID=abc123", "CLOUD_UID=1"]
TITLE = "Other shop" if VARIANT == "other" else "iBarn"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def field(self, search):
        value = escape(search, quote=MODE != "vuln")
        return f'<input type="text" class="form-control" id="search" name="search" value="{value}">'

    def app(self, query):
        head = f"<!DOCTYPE html><html><head>\n    <title>{TITLE}</title>\n</head><body>"
        search = query.get("search", [""])[0]
        if query.get("m") == ["user"]:
            return self.reply(200, head + '<input type="text" name="userName" id="userName">'
                              '<input type="password" name="passWord" id="passWord"></body></html>')
        if query.get("m") == ["core"] and query.get("a") == ["own"]:
            if query.get("urlkey") != [SHARE] or VARIANT == "php8":
                return self.reply(200, head + "The file does not exist</body></html>")
            return self.reply(200, head + self.field(search) + "</body></html>")
        sent = self.headers.get("Cookie", "")
        if not all(c in sent for c in COOKIES):
            return self.reply(302, "", [("Location", "index.php?m=user")])
        if VARIANT == "php8":
            return self.reply(500, head + "<b>Fatal error</b>: Uncaught Error: Undefined constant")
        self.reply(200, head + self.field(search) + "</body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode())
        if urlsplit(self.path).path != PREFIX + "/index.php" or form.get("a") != ["login"]:
            return self.reply(404, "Not found")
        if form.get("userName") == [USER] and form.get("passWord") == [PASSWORD]:
            return self.reply(200, '{"code":1,"data":["ok"]}', [("Set-Cookie", c + "; path=/") for c in COOKIES])
        self.reply(200, '{"code":0,"data":["failed"]}', [("Set-Cookie", COOKIES[0] + "; path=/")])

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == PREFIX + "/index.php":
            return self.app(parse_qs(url.query))
        if url.path != PREFIX + "/html/pay.php":
            return self.reply(404, "Not found")
        head = f"<!DOCTYPE html><html><head>\n    <title>{TITLE}</title>\n</head><body>"
        if VARIANT == "php8":
            return self.reply(200, head + "<b>Fatal error</b>: Uncaught Error: Undefined constant")
        value = escape(parse_qs(url.query).get("search", [""])[0], quote=MODE != "vuln")
        self.reply(200, head + f'<input type="text" class="form-control" id="search" name="search" value="{value}"></body></html>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
