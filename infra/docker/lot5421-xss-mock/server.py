#!/usr/bin/env python3
"""Mock for LGSL, 2ClickPortal, DInGO dLibra and Kofax TotalAgility reflected XSS tests.

PRODUCT picks the application, LAB_MODE vuln|patched whether input is escaped. OTHER=1 is another product that
reflects the input unescaped, EMPTY=1 an LGSL without servers, DLIBRA_VERSION the version in the dLibra footer.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LAB_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "lgsl")
OTHER = os.environ.get("OTHER") == "1"
EMPTY = os.environ.get("EMPTY") == "1"
DLIBRA = os.environ.get("DLIBRA_VERSION", "6.3.19" if VULN else "6.3.20")
STATE = "dDwtMTIzNDU2Nzg5Ozs+/x="


def out(value):
    return value if VULN or OTHER else html.escape(value, quote=True)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if PRODUCT == "lgsl" and url.path == "/lgsl_files/lgsl_list.php":
            link = out(self.headers.get("Referer", ""))
            if OTHER:
                return self._send(200, f"<a href='{link}'>back</a>")
            row = "" if EMPTY else f"<tr><td><a href='{link}&game=source'><img class='game_icon'></a></td></tr>"
            return self._send(200, f"<table id='server_list_table'>{row}</table><div><a href='https://github.com/tltneon/lgsl'>"
                                   "Powered by LGSL</a> | <a href='https://github.com/tltneon/lgsl/releases'>v 6.2.1</a></div>")
        if PRODUCT == "2clickportal" and url.path == "/szukaj/":
            term = out(query.get("string", [""])[0])
            footer = "Other CMS" if OTHER else "Realizacja: <a href='#'>2ClickPortal</a>"
            return self._send(200, f'<form><input name="string" value="{term}"></form><footer>{footer}</footer>')
        if PRODUCT == "dlibra":
            footer = "Another library" if OTHER else f"This service runs on <a href='#'>DInGO dLibra {DLIBRA}</a> software"
            if url.path in ("/", "/dlibra/"):
                return self._send(200, f"<h1>Digital Library</h1><footer>{footer}</footer>")
            if url.path == "/dlibra/indexsearch":
                term = out(query.get("filter", [""])[0])
                return self._send(200, f'<input name="filter" value="{term}"><footer>{footer}</footer>')
        if PRODUCT == "totalagility" and url.path.startswith("/TotalAgility/Kofax/BrowserDevice/ScanFront"):
            return self._send(200, self.page(url.path.rsplit("/", 1)[1], "", ""))
        self._send(404, "Not found")

    def page(self, name, connection, width):
        if OTHER:
            return (f'<title>Device page</title><form method="post"><input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" '
                    f'value="{STATE}" /><input name="a" value="{connection}"><input name="b" value="{width}"></form>')
        title = "Kofax TotalAgility"
        return (f'<title>{title}</title><form method="post" action="./{name}">'
                f'<input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" value="{STATE}" />'
                f'<input name="mfpConnectionId" value="{connection}"><input name="mfpScreenResolutionWidth" value="{width}"></form>')

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        path = urlsplit(self.path).path
        if PRODUCT == "totalagility" and path.startswith("/TotalAgility/Kofax/BrowserDevice/ScanFront"):
            if form.get("__VIEWSTATE", [""])[0] != STATE:
                return self._send(500, "Validation of viewstate MAC failed.")
            values = [form.get(k, [""])[0] for k in ("mfpConnectionId", "mfpScreenResolutionWidth")]
            return self._send(200, self.page(path.rsplit("/", 1)[1], out(values[0]), out(values[1])))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
