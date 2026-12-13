#!/usr/bin/env python3
"""Matt Wright FormMail mock — return_link_url javascript: link (CVE-2009-1776).

Serves /cgi-bin/formmail.pl. A plain GET prints FormMail's "no recipient" error
page with the footer version. With recipient=<user>@localhost (or the Host name)
it prints the confirmation page; in vuln mode the return link is echoed as an
unvalidated <a href> anchor, as FormMail <= 1.92 does.

FORMMAIL_MODE
  vuln              1.92: accepts the recipient, echoes the link unvalidated.
  vuln_norecipient  1.92, but @recipients rejects every recipient (version-only).
  patched           1.93: javascript: links are dropped.
  other             an unrelated script at the same path (no FormMail text).
  echo              (TN) every request answers 200 and echoes the raw (decoded) request line.
"""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("FORMMAIL_MODE", "patched")
VERSION = "1.93" if MODE == "patched" else "1.92"
FOOTER = ('<hr size=1 width=75%%><p align=center><font size=-1><a href="http://www.scriptarchive.com/'
          'formmail.html">FormMail</a> V%s &copy; 1995 - 2002 Matt Wright<br>A Free Product of '
          "Matt's Script Archive, Inc.</font></p>" % VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            # TN: answers every request 200 and echoes the raw (decoded) request line
            return self._send(200, "<html><body><pre>%s</pre></body></html>" % unquote(self.requestline))
        u = urlsplit(self.path)
        if u.path != "/cgi-bin/formmail.pl":
            self._send(404, "Not found")
            return
        if MODE == "other":
            self._send(200, "<html><body>Mail form: no recipient given.</body></html>")
            return
        q = parse_qs(u.query)
        rcpt = q.get("recipient", [""])[0]
        host = (self.headers.get("Host") or "").split(":")[0]
        allowed = MODE != "vuln_norecipient" and rcpt.split("@")[-1] in ("localhost", host)
        if not rcpt or not allowed:
            self._send(200, "<html><head><title>Error: Bad/No Recipient</title></head><body>"
                            "<h1>Error: Bad/No Recipient</h1><p>There was no recipient or an invalid "
                            "recipient specified in the data sent to FormMail.</p>%s</body></html>" % FOOTER)
            return
        url = q.get("return_link_url", [""])[0]
        title = q.get("return_link_title", [""])[0]
        link = ""
        if url and title:
            if MODE == "patched" and not url.lower().startswith(("http://", "https://")):
                link = ""
            else:
                link = '<ul><li><a href="%s">%s</a></ul>' % (url, escape(title))
        self._send(200, "<html><head><title>Thank You</title></head><body><h1>Thank You For Filling "
                        "Out This Form</h1>%s%s</body></html>" % (link, FOOTER))

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
