#!/usr/bin/env python3
"""Selena Sol's Guestbook mock — guestbook.cgi SSI injection (CVE-1999-0237).

guestbook.cgi 3.0 (Selena Sol, 1996) parses the form with cgi-lib.pl
ReadParse, replaces the setup file's @bad_words with "censored", and strips
HTML tags only when $allow_html is not "yes" (the default setup ships
$allow_html = yes). It then checks @required_fields: when one is empty it
prints missing_required_field_note ("Woopsy, You forgot to fill out $field
…"), then output_add_form, which echoes the filtered fields, and exits
before guestbook.html is opened. The mock reproduces that page at SELENA_PATH
(POST; a GET shows the empty add form, as the script does) and never stores
an entry.

SELENA_MODE
  vuln     guestbook.cgi 3.0 defaults: no filter, so a complete
           <!--#echo … --> SSI directive comes back intact.
  patched  a fixed copy: complete <!-- … --> comments removed from every
           field (the CERT VB-97.02 fix) and HTML tags stripped (3.0's
           $allow_html check as it was meant to work).
  echo     a plain script that echoes the raw field (no "forgot to fill
           out" error page) — the feed must not report it.

SELENA_PATH  where the script is served (default /cgi-bin/guestbook.cgi).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_to_bytes

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("SELENA_MODE", "patched")
SCRIPT = os.environ.get("SELENA_PATH", "/cgi-bin/guestbook.cgi")

BAD_WORDS = ("fuck", "shit", "piss", "damn", "hell")
REQUIRED = ("realname", "comments")
COMMENT = re.compile(r"<!--(.|\n)*-->", re.S)
TAG = re.compile(r"<([^>]|\n)*>")


def parse(buf):
    form = {}
    for pair in buf.split("&"):
        if not pair:
            continue
        name, _, value = pair.partition("=")
        name = unquote_to_bytes(name.replace("+", " ")).decode("latin-1")
        value = unquote_to_bytes(value.replace("+", " ")).decode("latin-1")
        form[name] = value
    for k in form:
        for w in BAD_WORDS:
            form[k] = re.sub(r"\b%s\b" % w, "censored", form[k], flags=re.I)
        if MODE == "patched":
            form[k] = TAG.sub("", COMMENT.sub("", form[k]))
    return form


def add_form(f):
    g = lambda k: f.get(k, "")
    return (
        '<FORM METHOD = "POST" ACTION = "%s">\n<TABLE>\n'
        '<TR><TH ALIGN = "left">Your Name:</TH>'
        '<TD><INPUT TYPE = "text" NAME = "realname" SIZE = "40" VALUE = "%s"></TD></TR>\n'
        '<TR><TH ALIGN = "left">E-Mail:</TH>'
        '<TD><INPUT TYPE = "text" NAME = "email" SIZE = "40" VALUE = "%s"></TD></TR>\n'
        '<TR><TH ALIGN = "left">URL:</TH>'
        '<TD><INPUT TYPE = "text" NAME = "url" SIZE = "40" VALUE = "%s"></TD></TR>\n'
        '<TR><TH ALIGN = "left">City:</TH>'
        '<TD><INPUT TYPE = "text" NAME = "city" SIZE = "15" VALUE = "%s"></TD></TR>\n'
        '<TR><TH ALIGN = "left">State:</TH>'
        '<TD><INPUT TYPE = "text" NAME = "state" SIZE = "15" VALUE = "%s"></TD></TR>\n'
        '<TR><TH ALIGN = "left">Country:</TH>'
        '<TD><INPUT TYPE = "text" NAME = "country" SIZE = "15" VALUE = "%s"></TD></TR>\n'
        '<TR><TH ALIGN = "left">Comments:</TH>'
        '<TD><TEXTAREA NAME = "comments" COLS = "60" ROWS = "4">\n%s</TEXTAREA></TD></TR>\n'
        "</TABLE>\n<CENTER>\n"
        '<INPUT TYPE = "submit" VALUE = "Submit Addition">\n<INPUT TYPE = "reset">\n'
        '</FORM>\n<P>\n<A HREF = "/guestbook.html">Back to the Guestbook Entries</A><BR>\n'
        "</CENTER>\n</BODY>\n</HTML>\n"
    ) % (SCRIPT, g("realname"), g("email"), g("url"), g("city"), g("state"),
         g("country"), g("comments"))


def missing_note(field):
    return (
        "<HTML>\n<HEAD>\n<TITLE>Data Entry Error</TITLE>\n</HEAD>\n"
        '<BODY BGCOLOR = "FFFFFF" TEXT = "000000">\n<BLOCKQUOTE>\n'
        "Woopsy, You forgot to fill out %s and I am not allowed to add\n"
        "your guestbook entry without it.  Would you please type something in\n"
        "below...\n</BLOCKQUOTE>\n" % field
    )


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

    def _handle(self, method, buf):
        if self.path.split("?", 1)[0] != SCRIPT:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE == "echo":
            self._send(200, "<html><body><pre>%s</pre></body></html>" % buf)
            return
        form = parse(buf)
        if form.get("action") == "add" or method == "GET":
            self._send(200, "<HTML><HEAD><TITLE>Guestbook (Add Form)</TITLE></HEAD><BODY>\n"
                       + add_form(form))
            return
        for field in REQUIRED:
            if not form.get(field):
                self._send(200, missing_note(field) + add_form(form))
                return
        # An entry would be written here; the feed never sends one.
        self._send(500, "<html><body>entries are not stored by this mock</body></html>")

    def do_GET(self):
        self._handle("GET", "")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self._handle("POST", self.rfile.read(n).decode("latin-1") if n else "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
