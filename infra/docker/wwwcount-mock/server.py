#!/usr/bin/env python3
"""WWW Homepage Access Counter (Count.cgi) mock — CVE-1999-0021.

Count.cgi?<query> answers with a GIF counter image whose GIF comment extension
carries "\\nCount.cgi <version> \\nBy <author>\\nURL: <url>\\n", as Count 2.x writes
it (main.c MogrifyImage()).

WWWCOUNT_MODE:
  vuln     Count.cgi 2.3 (WWWCOUNT_VERSION overrides the version)
  patched  Count.cgi 2.4, the fixed release
  textpage no counter image: Count.cgi answers with an HTML docs page that quotes
           "Count.cgi 2.3" as text — a target that must NOT be reported
WWWCOUNT_DIR: folder holding Count.cgi (default /cgi-bin, "" = web root)
WWWCOUNT_KEYWORDS:
  v2       (default) the query keywords Count 2.x parses (parse.c ParseQueryString());
           any other keyword (e.g. "align") gets the "Bad keyword" error image, which
           carries NO version comment, as in the real 2.3
  legacy   an older counter that answers ?align=... with the counter image and
           rejects "lit" — exercises the feed's fallback probe
"""
import os
import struct
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WWWCOUNT_MODE", "patched")
DEFAULT_VERSION = "2.4" if MODE == "patched" else "2.3"
VERSION = os.environ.get("WWWCOUNT_VERSION", DEFAULT_VERSION)
CGI_DIR = os.environ.get("WWWCOUNT_DIR", "/cgi-bin")
KEYWORDS = os.environ.get("WWWCOUNT_KEYWORDS", "v2")

V2_KEYWORDS = {"ft", "frgb", "chcolor", "srgb", "prgb", "tr", "trgb", "md", "pad", "dd",
               "st", "istrip", "comma", "nsegment", "df", "degrees", "lit", "display",
               "image", "dformat", "tformat", "script", "user", "timezone"}
LEGACY_KEYWORDS = {"align", "df", "dd", "ft"}


def counter_gif(version):
    """Counter image (MogrifyImage() sets the version comment)."""
    comment = ("\nCount.cgi %s \nBy muquit@semcor.com\n"
               "URL: http://www.semcor.com/~muquit/Count.html\n" % version).encode()
    return gif(comment)


def gif(comment=None):
    """1x1 GIF89a; StringImage() error images have no comment extension."""
    out = b"GIF89a" + struct.pack("<HHBBB", 1, 1, 0x80, 0, 0)
    out += b"\x00\x00\x00\xff\xff\xff"                     # 2-entry colour table
    if comment:
        out += b"\x21\xfe" + bytes([len(comment)]) + comment + b"\x00"  # comment extension
    out += b"\x2c" + struct.pack("<HHHHB", 0, 0, 1, 1, 0)  # image descriptor
    out += b"\x02\x02\x44\x01\x00"                         # LZW data
    out += b"\x3b"
    return out


TEXT_PAGE = """<html><head><title>Counter docs</title></head><body>
<h1>WWW Homepage Access Counter</h1>
<p>This site used Count.cgi 2.3 by Muhammad A Muquit until it was removed.</p>
</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == CGI_DIR + "/Count.cgi":
            if MODE == "textpage":
                self._send(200, TEXT_PAGE, "text/html")
                return
            query = self.path.split("?", 1)[1] if "?" in self.path else ""
            if not query:
                self._send(200, gif(), "image/gif")  # "Empty QUERY_STRING!" error image
                return
            allowed = LEGACY_KEYWORDS if KEYWORDS == "legacy" else V2_KEYWORDS
            keys = [kv.split("=", 1)[0].lower() for kv in query.split("&") if kv]
            if all(k in allowed for k in keys):
                self._send(200, counter_gif(VERSION), "image/gif")
            else:
                self._send(200, gif(), "image/gif")  # "Bad keyword" error image
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
