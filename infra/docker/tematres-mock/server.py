#!/usr/bin/env python3
"""TemaTres 1.031 mock — letra SQL injection / XSS (CVE-2009-1583/1584) and the
login.php id_correo_electronico SQL injection (CVE-2009-1585).

index.php?letra= and login.php's id_correo_electronico are pasted between
quotes into a query (magic_quotes_gpc off) and the application prints MySQL
errors. The page prints the letra value raw.

The SQL engine is emulated: only a quoted-string breakout carrying
  AND extractvalue(1,concat(0x7e,(SELECT <a>*<b>))) AND '...
produces the XPath error; any other odd quote gives a plain syntax error.

Modes (TT_MODE):
  vuln     all flaws; no magic quotes.
  patched  values escaped and HTML-encoded.
  echo     request-echo honeypot: every request answered 200 with the raw
           request line and headers echoed back.
  reflect  honeypot: echoes every value raw, fake XPath error quoting the
           payload text, evaluates nothing.
TT_DIR (default "") is the install directory, e.g. "/tematres".
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("TT_MODE", "patched")
BASE = os.environ.get("TT_DIR", "").rstrip("/")

PAGE = """<html><head><title>TemaTres - Vocabulary server</title></head>
<body><h1>TemaTres</h1>
{content}
<hr><small>Powered by TemaTres 1.031</small></body></html>
"""
XPATH = re.compile(
    r"^[^'\\]*'\s+AND\s+extractvalue\(1,concat\(0x7e,\(SELECT (\d+)\*(\d+)\)\)\)\s+AND\s+'[^']*'?=?'?[^']*$", re.I)


def db_error(value):
    """Return the printed MySQL error for a value pasted between quotes, or None."""
    if MODE == "reflect":
        if "extractvalue" in value.lower():
            return "XPATH syntax error: '~%s'" % value
        return None
    m = XPATH.match(value)
    if m:
        return "XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2)))
    if value.count("'") % 2:
        return ("You have an error in your SQL syntax; check the manual that corresponds to your "
                "MySQL server version for the right syntax to use near '%s' at line 1" % value)
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _show(self, value, label):
        v = html.escape(value) if MODE == "patched" else value
        err = None if MODE == "patched" else db_error(value)
        out = "<p>%s: %s</p>" % (label, v)
        if err:
            out += "<p><b>Database error:</b> %s</p>" % (err if MODE != "patched" else html.escape(err))
        self._send(200, PAGE.format(content=out))

    def _route(self, method):
        if MODE == "echo":
            txt = self.requestline + "\n" + "".join("%s: %s\n" % kv for kv in self.headers.items())
            return self._send(200, "<html><body><pre>" + txt + "</pre>\n" + unquote(txt) + "</body></html>")
        split = urlsplit(self.path)
        path = split.path
        if BASE and not path.startswith(BASE + "/"):
            return self._send(404, "<h1>Not Found</h1>")
        page = path[len(BASE):]
        get = dict(parse_qsl(split.query, keep_blank_values=True))
        post = {}
        if method == "POST":
            n = int(self.headers.get("Content-Length") or 0)
            post = dict(parse_qsl(self.rfile.read(n).decode("latin-1"), keep_blank_values=True))
        if page in ("/", "/index.php"):
            if "letra" in get:
                return self._show(get["letra"], "Letter")
            return self._send(200, PAGE.format(content="<p>Welcome.</p>"))
        if page == "/login.php" and method == "POST":
            return self._show(post.get("id_correo_electronico", ""), "Login")
        return self._send(404, "<h1>Not Found</h1>")

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
