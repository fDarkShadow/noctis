#!/usr/bin/env python3
"""Bitweaver 2.6 boards/boards_rss.php mock (RSS feed cache file name).

vuln    rss_inc.php 1.13: an unknown "version" value is kept as the feed
        format name and lands in the cache file name
        TEMP/rss/boards/<Host>_p-1_<version>.xml; PHP resolves "<dir>/../"
        itself, the feed is "written" there and Content-Disposition names
        basename(<path>).
patched rss_inc.php 1.14: unknown values fall back to "RSS0.91".

temp/rss/ always exists (rss_inc.php creates it); temp/rss/boards/ only
after a normal (non-traversal) boards feed request, since mkdir_p() refuses
paths holding "..". Writing into a folder that does not exist fails with
the feed creator's error, without the Content-Disposition header.
"""
import os
import posixpath
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("BITWEAVER_MODE", "patched") == "vuln"

TEMP = "/var/www/bitweaver/temp/"
DIRS = {TEMP.rstrip("/"), TEMP + "rss"}
KNOWN = {
    "0": "RSS0.91", "rss091": "RSS0.91", "1": "RSS1.0", "rss10": "RSS1.0",
    "2": "RSS2.0", "rss20": "RSS2.0", "3": "PIE0.1", "pie01": "PIE0.1",
    "4": "MBOX", "mbox": "MBOX", "5": "ATOM", "atom": "ATOM",
    "6": "ATOM0.3", "atom03": "ATOM0.3", "7": "OPML", "opml": "OPML",
    "8": "HTML", "html": "HTML", "9": "JS", "js": "JS",
}

HOME = (
    "<html><head><title>bitweaver - Home</title></head><body>"
    "<div id=\"bitfoot\">Powered by <a href=\"http://www.bitweaver.org\">bitweaver</a></div>"
    "</body></html>"
)


def feed(host):
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!-- generator="FeedCreator 1.7.2" -->\n'
        '<rss version="0.91">\n'
        "    <channel>\n"
        "        <title> Feed</title>\n"
        "        <description></description>\n"
        f"        <link>http://{host}/boards/</link>\n"
        f"        <lastBuildDate>{formatdate(usegmt=True)}</lastBuildDate>\n"
        "        <generator>FeedCreator 1.7.2</generator>\n"
        "    </channel>\n"
        "</rss>\n"
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Set-Cookie", "BWSESSION=0123456789abcdef0123456789; path=/")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path in ("/", "/index.php"):
            self._send(200, HOME)
            return
        if url.path != "/boards/boards_rss.php":
            self._send(404, "<h1>Not Found</h1>")
            return
        host = self.headers.get("Host", "")
        version = parse_qs(url.query).get("version", [""])[0] or "RSS0.91"
        name = KNOWN.get(version, version if VULN_MODE else "RSS0.91")
        cache = TEMP + "rss/boards/" + host + "_p-1_" + name + ".xml"
        path = posixpath.normpath(cache)
        if ".." not in cache:
            DIRS.add(posixpath.dirname(path))  # mkdir_p(dirname) succeeds
        if "\x00" in path or posixpath.dirname(path) not in DIRS:
            self._send(200, "<br /><b>Error creating feed file, please check write permissions.</b><br />")
            return
        self._send(
            200,
            feed(host),
            ct="application/xml; charset=UTF-8;",
            extra={"Content-Disposition": "inline; filename=" + posixpath.basename(path)},
        )

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
