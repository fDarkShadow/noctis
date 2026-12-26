#!/usr/bin/env python3
"""AnteeoWMS login portal mock (CVE-2024-44349). ANTEEO_MODE: vuln, patched (4.7.34), quiet (vulnerable version,
database errors hidden), reflect (echoes the posted user name), other (another ASP.NET login)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
import html
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("ANTEEO_MODE", "patched")
VERSION = "4.7.34" if MODE == "patched" else "4.7.31"
USER = "ctl00$MainContentPlaceHolder$ASPxCallbackPanel$UsrAuthLogin"


def page():
    brand = "Other portal" if MODE == "other" else "Platforma logistyczna ANTEEO"
    return ('<html><body><form method="post" action="./default.aspx">'
            '<input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" value="/wEPDwUJ+a=" />'
            '<input type="hidden" name="__VIEWSTATEGENERATOR" id="__VIEWSTATEGENERATOR" value="CA0B0334" />'
            '<input type="hidden" name="__EVENTVALIDATION" id="__EVENTVALIDATION" value="/wEdAAT4+b=" />'
            '<span>%s</span><span>Internetowy Pulpit Kontrahenta - IPK STD v%s (ON-PREMISE)</span>'
            '<input name="ctl00$MainContentPlaceHolder$ASPxCallbackPanel$UsrAuthLogin" /></form></body></html>') % (brand, VERSION)

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()

    def do_GET(self):
        if self.path == "/default.aspx":
            return self._send(200, page())
        self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self._form())
        user = form.get(USER, [""])[0]
        if self.path != "/default.aspx" or "__VIEWSTATE" not in form:
            return self._send(404, "Not found")
        if MODE == "reflect":
            return self._send(200, "0|/*DX*/({'result':'%s'})" % html.escape(user))
        if MODE == "vuln" and "CAST('NOCTIS'+CAST(1337*3 AS varchar) AS int)" in user:
            message = "Unexpected error.Conversion failed when converting the varchar value \\'NOCTIS4011\\' to data type int."
        else:
            message = "Unexpected error.No permissions to login."
        self._send(200, '0|/*DX*/({\'result\':\'<span id="errorLabel">%s</span>\'})' % message)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
