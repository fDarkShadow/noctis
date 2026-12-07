#!/usr/bin/env python3
"""Irokez CMS 0.7.1 mock — PATH_INFO of the default URI reaches the select() query.

GET <dir>/ru/news/<id> builds a query from the last path segment. The mock does not run a
database: it recognises the two shapes the feed sends (a syntax-breaking quote, and an
EXTRACTVALUE error proof with a computed concat) and answers like MySQL surfaced by the CMS.

IROKEZ_MODE:
  vuln         — id concatenated unquoted:  ... WHERE id = <id>
  vuln_quoted  — id concatenated in quotes: ... WHERE id = '<id>'
  magicq       — magic_quotes_gpc on: quotes escaped, nothing breaks out
  syntax_only  — a quote gives the syntax error but EXTRACTVALUE errors are not shown
  patched      — id cast to an integer
IROKEZ_DIR: install directory prefix ("" = web root, default).
IROKEZ_BRAND=0: the home page lacks the Irokez title (not the product).
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("IROKEZ_MODE", "patched")
DIR = os.environ.get("IROKEZ_DIR", "")
BRAND = os.environ.get("IROKEZ_BRAND", "1") != "0"

XPATH = re.compile(r"extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)", re.I)


def run_query(raw):
    """Return ('ok'|'notfound'|'error', detail)."""
    if MODE == "patched":
        return "notfound", ""
    if MODE == "magicq":
        return "notfound", ""
    if MODE == "syntax_only":
        if "'" in raw and "extractvalue" not in raw.lower():
            return "error", "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '%s' at line 1" % raw[raw.index("'"):]
        return "ok" if raw == "7" else "notfound", ""
    quoted = MODE == "vuln_quoted"
    if quoted:
        m = re.fullmatch(r"(\d+)'\s+AND\s+(extractvalue\(.*\))\s+AND\s+'1'='1", raw, re.I)
        if m:
            x = XPATH.fullmatch(m.group(2))
            if x:
                return "error", "XPATH syntax error: '~%d'" % (int(x.group(1)) * int(x.group(2)))
        if "'" in raw:
            return "error", "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '%s'' at line 1" % raw.split("'")[-1]
        return "ok" if raw == "7" else "notfound", ""
    m = re.fullmatch(r"(\d+)\s+AND\s+(extractvalue\(.*\))", raw, re.I)
    if m:
        x = XPATH.fullmatch(m.group(2))
        if x:
            return "error", "XPATH syntax error: '~%d'" % (int(x.group(1)) * int(x.group(2)))
    if "'" in raw:
        return "error", "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '%s' at line 1" % raw[raw.index("'"):]
    return "ok" if raw == "7" else "notfound", ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path)
        if not path.startswith(DIR + "/") and path != DIR:
            return self._send(404, "Not found")
        rest = path[len(DIR):]
        title = "Irokez CMS" if BRAND else "Welcome"
        if rest in ("", "/", "/ru", "/ru/"):
            return self._send(200, "<html><head><title>%s</title></head><body><h1>Home</h1></body></html>" % title)
        m = re.fullmatch(r"/ru/news/(.*)", rest, re.S)
        if not m:
            return self._send(404, "Not found")
        state, detail = run_query(m.group(1))
        if state == "error":
            return self._send(200, "<html><head><title>%s</title></head><body><pre>%s</pre></body></html>" % (title, detail.replace("<", "&lt;")))
        if state == "ok":
            return self._send(200, "<html><head><title>%s</title></head><body><h1>News 7</h1></body></html>" % title)
        return self._send(200, "<html><head><title>%s</title></head><body><p>No such page.</p></body></html>" % title)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
