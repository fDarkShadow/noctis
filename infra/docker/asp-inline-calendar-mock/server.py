#!/usr/bin/env python3
"""ASP Inline Corporate Calendar (classic ASP + Access) mock — CVE-2005-1481.

CALENDAR_MODE:
  vuln      details.asp / defer.asp splice Event_ID into
            "... WHERE Event_ID LIKE '<value>'" (quoted string context): an
            unbalanced quote yields the Jet "Syntax error in string in query
            expression" 500 page, a balanced value runs fine.
  numeric   vuln, but Event_ID is spliced unquoted ("Event_ID LIKE <value>"):
            an unbalanced quote yields "Syntax error in string", a stray word
            "Syntax error (missing operator)".
  defer     vuln on defer.asp only (details.asp validates Event_ID).
  patched   a non-numeric Event_ID is rejected with a plain 200 page.
  sqlerr    not the calendar: a page that prints the "Syntax error in string"
            Jet error quoting Event_ID for ANY value (balanced or not) — a
            honeypot / reflector; the feed must stay clean.
CALENDAR_DIR: install dir (default /calendar; "" = web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("CALENDAR_MODE", "patched")
BASE = os.environ.get("CALENDAR_DIR", "/calendar")

PAGE = """<html><head><title>Inline Corporate Calendar</title></head>
<body bgcolor="#FFFFFF"><font face="Verdana" size="2">
{content}
<p><font size="1">ASP Inline Corporate Calendar</font></p>
</font></body></html>
"""


def jet_error(script, msg, expr):
    # Classic ASP + Jet OLE DB provider: IIS sends the provider error as a 500 page.
    return ("<font face=\"Arial\" size=2>\n<p>Microsoft JET Database Engine</font> "
            "<font face=\"Arial\" size=2>error '80040e14'</font>\n<p>\n"
            "<font face=\"Arial\" size=2>%s in query expression '%s'.</font>\n<p>\n"
            "<font face=\"Arial\" size=2>%s</font>"
            "<font face=\"Arial\" size=2>, line 31</font>\n" % (msg, expr, script))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Server", "Microsoft-IIS/5.0")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        # ASP Request() names are case-insensitive
        q = {k.lower(): v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        path = u.path.lower()
        pages = {(BASE + "/details.asp").lower(): "details.asp",
                 (BASE + "/defer.asp").lower(): "defer.asp"}
        if path in pages:
            self.event(BASE + "/" + pages[path], pages[path], q.get("event_id", ""))
        elif path in ((BASE + "/").lower(), (BASE + "/default.asp").lower()) or (BASE == "" and path == "/"):
            self._send(200, PAGE.format(content='<a href="details.asp?Event_ID=1">Staff meeting</a>'))
        else:
            self._send(404, "<html><body><h1>The page cannot be found</h1></body></html>")

    def event(self, script, page, val):
        if MODE == "sqlerr":
            self._send(500, jet_error(script, "Syntax error in string", "Event_ID LIKE '" + val + "'"))
            return
        vuln = MODE in ("vuln", "numeric") or (MODE == "defer" and page == "defer.asp")
        if not vuln:
            if not val.isdigit():
                self._send(200, PAGE.format(content="<p>No event was found.</p>"))
            else:
                self._send(200, PAGE.format(content="<h3>Staff meeting</h3><p>Event %s</p>" % val))
            return
        if MODE == "numeric":
            expr = "Event_ID LIKE " + val
            if val.count("'") % 2:
                self._send(500, jet_error(script, "Syntax error in string", expr))
            elif not val.isdigit():
                self._send(500, jet_error(script, "Syntax error (missing operator)", expr))
            else:
                self._send(200, PAGE.format(content="<h3>Staff meeting</h3>"))
            return
        expr = "Event_ID LIKE '" + val + "'"
        if val.count("'") % 2:
            self._send(500, jet_error(script, "Syntax error in string", expr))
        else:
            # balanced value: the query parses (no such event, or the event)
            self._send(200, PAGE.format(content="<p>No event was found.</p>" if not val.isdigit()
                                        else "<h3>Staff meeting</h3>"))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
