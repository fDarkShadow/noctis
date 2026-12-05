#!/usr/bin/env python3
# Mock for CVE-2017-18123 — DokuWiki lib/exe/ajax.php reflected file download.
#
# Real DokuWiki answers an unknown ajax call with
#   header('Content-Type: text/html; charset=utf-8');
#   print "AJAX call '".htmlspecialchars($call)."' unknown!\n";
# htmlspecialchars() leaves "|" (and other shell metacharacters) untouched, so
# "||cmd||" comes back verbatim in a 200 reply (release-2017-02-19e and older).
# Fixed by commit 238b8e8 (release-2018-04-22): the call parameter is passed
# through utf8_stripspecials() first, which removes "|", so the reply reads
# "AJAX call 'cmd' unknown!".
#
# DOKUWIKI_MODE
#   vuln    : 2017-02-19e behaviour (htmlspecialchars only).
#   patched : 2018-04-22 behaviour (utf8_stripspecials, then hsc).
#   static  : a page that always prints the well-known "||calc||" reply,
#             whatever the request — the feed's random marker must not fire.
# DOKUWIKI_DIR
#   install path, default "/dokuwiki" (so the feed's dir loop is exercised);
#   every other path answers 404.
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("DOKUWIKI_MODE", "patched")
DIR = os.environ.get("DOKUWIKI_DIR", "/dokuwiki")

# ASCII part of DokuWiki's $UTF8_SPECIAL_CHARS2 plus \x00-\x19, as stripped
# by utf8_stripspecials() (inc/utf8.php).
SPECIALS = re.compile(r"[\x00-\x1a !\"#$%&'()+,/;<=>?@\[\\\]^`{|}~\x7f-\xbf]")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != DIR + "/lib/exe/ajax.php":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        if MODE == "static":
            self._send(200, "AJAX call '||calc||' unknown!\n")
            return
        call = None
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "call":
                call = v
        if call is None:
            self._send(200, "")  # ajax.php just exits
            return
        if MODE == "patched":
            call = SPECIALS.sub("", call)
        # htmlspecialchars() default flags (PHP < 8.1): & " < > only.
        shown = html.escape(call, quote=False).replace('"', "&quot;")
        self._send(200, "AJAX call '" + shown + "' unknown!\n")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
