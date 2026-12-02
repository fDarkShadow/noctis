#!/usr/bin/env python3
"""Allegro RomPager mock — CVE-2014-9222 ("Misfortune Cookie").

RomPager < 4.34 stores each `C<n>=<value>` cookie at index <n> of a fixed-size
array without a bounds check. On the affected firmware builds index 107373883
lands on the buffer holding the request URL, so the cookie value overwrites the
URL the server then tries to serve: the 404 page names the cookie value, not
the path the client requested.

ROMPAGER_MODE=vuln     RomPager/4.07 — `C107373883=<v>` replaces the request URL.
ROMPAGER_MODE=patched  RomPager/4.34 — cookies never touch the URL; the 404 page
                       names the path actually requested.

ROMPAGER_ERRPAGE=vendor  a vendor-rebranded error page (as on ZyXEL / TP-Link
                       builds): 404 naming the URL without RomPager's stock
                       "was not found on the RomPager server" sentence.
"""
import os
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

VULN_MODE = os.environ.get("ROMPAGER_MODE", "patched") == "vuln"
SERVER = "RomPager/4.07 UPnP/1.0" if VULN_MODE else "RomPager/4.34 UPnP/1.0"
OVERWRITE_INDEX = "C107373883"
VENDOR_PAGE = os.environ.get("ROMPAGER_ERRPAGE", "stock") == "vendor"

NOT_FOUND = (
    "<html>\n<head>\n<title>Object Not Found</title></head><body>\n"
    "<h1>Object Not Found</h1>The requested URL '{url}' was not found on the "
    "RomPager server.\n<p>Return to <A HREF=\"\">last page</A><p>\n</body></html>\n"
)

VENDOR_NOT_FOUND = (
    "<html><head><title>404 Error</title></head><body>\n"
    "<h2>Page not found</h2><p>{url}</p>\n</body></html>\n"
)

LOGIN = (
    "<html><head><title>Protected Object</title></head><body>\n"
    "<h1>Protected Object</h1>This object on the RomPager server is protected.\n"
    "</body></html>\n"
)


class Handler(BaseHTTPRequestHandler):
    server_version = SERVER
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _url(self):
        url = urlsplit(self.path).path
        if VULN_MODE:
            cookie = SimpleCookie()
            try:
                cookie.load(self.headers.get("Cookie", ""))
            except Exception:
                pass
            if OVERWRITE_INDEX in cookie:
                # Out-of-bounds cookie write lands on the request-URL buffer.
                url = cookie[OVERWRITE_INDEX].value
        return url

    def do_GET(self):
        url = self._url()
        if url == "/":
            self._send(401, LOGIN, extra={"WWW-Authenticate": 'Basic realm="RomPager"'})
        else:
            page = VENDOR_NOT_FOUND if VENDOR_PAGE else NOT_FOUND
            self._send(404, page.format(url=url))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
