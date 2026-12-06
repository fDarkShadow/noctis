#!/usr/bin/env python3
"""Matt Wright's Guestbook mock — guestbook.pl SSI filter (CVE-1999-1053).

guestbook.pl 2.3.1 (Matt's Script Archive) decodes each form field, then
removes only complete comments with  s/<!--(.|\\n)*-->//g  (plus, when
$allow_html is 0, complete tags with  s/<([^>]|\\n)*>//g ). With no comments
field it prints its no_comments() form, which echoes the filtered fields, and
exits before touching guestbook.html. The mock reproduces that page (served at
GUESTBOOK_PATH, GET or POST) byte for byte; it never stores an entry.

GUESTBOOK_MODE
  vuln          guestbook.pl 2.3.1 defaults ($allow_html = 1).
  vuln_nohtml   $allow_html = 0: tags are stripped too, but an unclosed
                <!--#exec … directive still survives (no ">" to match).
  patched       the NMS drop-in replacement: every field HTML-escaped.
  echo          a naive script with the same page that echoes the raw field
                (no comment filter) — the feed must not report it.

GUESTBOOK_PATH  where the script is served (default /cgi-bin/guestbook.pl), e.g.
                /guestbook/guestbook.cgi for a copy renamed for a .cgi-only host.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_to_bytes

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("GUESTBOOK_MODE", "patched")
SCRIPT = os.environ.get("GUESTBOOK_PATH", "/cgi-bin/guestbook.pl")
CGIURL = SCRIPT
GBURL = "/guestbook.html"

COMMENT = re.compile(r"<!--(.|\n)*-->", re.S)
TAG = re.compile(r"<([^>]|\n)*>")
FIELDS = ("realname", "username", "city", "state", "country")


def parse(buf):
    form = {}
    for pair in buf.split("&"):
        name, _, value = pair.partition("=")
        value = value.split("=", 1)[0]  # Perl split(/=/) keeps the 2nd item only
        value = unquote_to_bytes(value.replace("+", " ")).decode("latin-1")
        if MODE in ("vuln", "vuln_nohtml"):
            value = COMMENT.sub("", value)
            if MODE == "vuln_nohtml":
                value = TAG.sub("", value)
        elif MODE == "patched":
            value = (value.replace("&", "&amp;").replace("<", "&lt;")
                     .replace(">", "&gt;").replace('"', "&quot;"))
        form[name] = value
    return form


def no_comments(f):
    g = {k: f.get(k, "") for k in FIELDS}
    return (
        "<html><head><title>No Comments</title></head>\n"
        "<body><h1>Your Comments appear to be blank</h1>\n"
        "The comment section in the guestbook fillout form appears\n"
        "to be blank and therefore the Guestbook Addition was not\n"
        "added.  Please enter your comments below.<p>\n"
        '<form method=POST action="%s">\n'
        'Your Name:<input type=text name="realname" size=30 '
        'value="%s"><br>\n'
        'E-Mail: <input type=text name="username"'
        'value="%s" size=40><br>\n'
        'City: <input type=text name="city" value="%s" '
        'size=15>, State: <input type=text name="state" '
        'value="%s" size=15> Country: <input type=text '
        'name="country" value="%s" size=15><p>\n'
        "Comments:<br>\n"
        '<textarea name="comments" COLS=60 ROWS=4></textarea><p>\n'
        "<input type=submit> * <input type=reset></form><hr>\n"
        'Return to the <a href="%s">Guestbook</a>.'
        "\n</body></html>\n"
    ) % (CGIURL, g["realname"], g["username"], g["city"], g["state"], g["country"], GBURL)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, buf):
        if self.path.split("?", 1)[0] != SCRIPT:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        form = parse(buf)
        if form.get("comments"):
            # An entry would be written here; the feed never sends one.
            self._send(500, "<html><body>entries are not stored by this mock</body></html>")
            return
        self._send(200, no_comments(form))

    def do_GET(self):
        self._handle("")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self._handle(self.rfile.read(n).decode("latin-1") if n else "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
