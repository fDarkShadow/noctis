#!/usr/bin/env python3
"""Directory listing enabled — target for general/directory-listing.

DIRLIST_MODE:
  vuln      /, /uploads/ and /backup/ answer 200 with an Apache-style "Index of"
            page; /icons/ with an IIS "[To Parent Directory]" page; the other
            probed directories 404.
  patched   directory indexing off: the same paths answer 403 / an ordinary home
            page; no listing marker anywhere.
  echo      every request answers 200 and echoes the raw request path in a
            heading ("Index of" is NOT produced by the server).
  catchall  every path answers 200 with an "Index of /" page (tarpit / soft-404);
            the random-directory control must suppress every finding.
  title     soft-404: every path answers 200 with the request path in <title>.
"""
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DIRLIST_MODE", "patched")


def apache_index(path):
    p = path.rstrip("/") or "/"
    return (
        '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN"><html><head>'
        "<title>Index of " + p + "</title></head><body><h1>Index of " + p + "</h1>"
        '<ul><li><a href="/">Parent Directory</a></li><li><a href="data.bak">data.bak</a></li>'
        "</ul><address>Apache/2.4.57 (Debian) Server at localhost Port 80</address></body></html>"
    )


def iis_index(path):
    return (
        "<html><head><title>localhost - " + path + "</title></head><body><H1>localhost - " + path + "</H1><hr>"
        '<pre>06/01/2024  10:12 AM &lt;dir&gt; <A HREF="' + path + 'sub/">sub</A><br>'
        '<A HREF="/">[To Parent Directory]</A><br></pre><hr></body></html>'
    )


LISTED = {"/": apache_index, "/uploads/": apache_index, "/backup/": apache_index, "/icons/": iis_index}
HOME = "<html><head><title>Welcome</title></head><body><h1>Welcome</h1><p>Home page.</p></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _any(self):
        path = self.path.split("?", 1)[0]
        if MODE == "echo":
            raw = self.requestline + "\r\n" + str(self.headers)
            self._send(200, "<html><body><pre>" + raw + "</pre>" + urllib.parse.unquote_plus(raw) + "</body></html>")
        elif MODE == "title":
            self._send(200, "<html><head><title>" + path + "</title></head><body>Page not found</body></html>")
        elif MODE == "catchall":
            self._send(200, apache_index("/"))
        elif MODE == "vuln" and path in LISTED:
            self._send(200, LISTED[path](path))
        elif MODE == "patched" and path == "/":
            self._send(200, HOME)
        elif MODE == "patched" and path in LISTED:
            self._send(403, "<html><body><h1>Forbidden</h1></body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    do_GET = _any
    do_POST = _any
    do_HEAD = _any


if __name__ == "__main__":
    serve(Handler, HTTPServer)
