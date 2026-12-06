#!/usr/bin/env python3
"""CactuShop 5.x (classic ASP) mock — CVE-2004-1881 / CVE-2004-1882.

CACTUSHOP_MODE:
  vuln     payonline.asp / mailorder.asp splice each strItems product ID
           (IDs joined by "z") into the product query unquoted (SQLi): a
           malformed ID yields the database syntax error page (HTTP 500).
           popuplargeimage.asp prints strImageTag raw into the page (XSS).
  patched  product IDs are checked as numbers (bad basket message, no error)
           and strImageTag is HTML-encoded.
  echo     not CactuShop: a catch-all 200 page echoing the decoded request URL
           raw (generic reflector) — both feeds must stay clean.
CACTUSHOP_DIR: install dir (default "" = web root; e.g. /cactushop).
CACTUSHOP_DB: mssql (default; SQL Server OLE DB error) or access (Jet error).
CACTUSHOP_FIXED: comma list of pages (payonline, mailorder, popup) that behave
  as patched in vuln mode — to exercise one vector at a time.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote

from mocklib import serve

MODE = os.environ.get("CACTUSHOP_MODE", "patched")
BASE = os.environ.get("CACTUSHOP_DIR", "")
DB = os.environ.get("CACTUSHOP_DB", "mssql").lower()
FIXED = {x.strip() for x in os.environ.get("CACTUSHOP_FIXED", "").lower().split(",") if x.strip()}

PAGE = """<html><head><title>CactuShop</title></head>
<body bgcolor="#FFFFFF">
<table width="100%"><tr><td><font face="Verdana" size="2"><b>My Shop</b></font></td></tr></table>
{content}
<p><font size="1">Powered by CactuShop</font></p>
</body></html>
"""


def db_error(script, item):
    # Classic ASP: IIS sends the provider error as a 500 page.
    if DB == "access":
        return ("<font face=\"Arial\" size=2>\n<p>Microsoft JET Database Engine</font> "
                "<font face=\"Arial\" size=2>error '80040e14'</font>\n<p>\n"
                "<font face=\"Arial\" size=2>Syntax error (missing operator) in query "
                "expression 'P_ID=%s'.</font>\n<p>\n<font face=\"Arial\" size=2>%s</font>"
                "<font face=\"Arial\" size=2>, line 118</font>\n" % (item, script))
    word = item.split(" ", 1)[1] if " " in item else item
    return ("<font face=\"Arial\" size=2>\n<p>Microsoft OLE DB Provider for SQL Server</font> "
            "<font face=\"Arial\" size=2>error '80040e14'</font>\n<p>\n"
            "<font face=\"Arial\" size=2>Incorrect syntax near '%s'.</font>\n<p>\n"
            "<font face=\"Arial\" size=2>%s</font>"
            "<font face=\"Arial\" size=2>, line 118</font>\n" % (word, script))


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

        if MODE == "echo":
            self._send(200, PAGE.format(content="<p>You asked for " + unquote(self.path) + "</p>"))
            return

        if path == (BASE + "/payonline.asp").lower():
            self.checkout(u.path, q, "payonline")
        elif path == (BASE + "/mailorder.asp").lower():
            self.checkout(u.path, q, "mailorder")
        elif path == (BASE + "/popuplargeimage.asp").lower():
            self.popup(q)
        elif path in ((BASE + "/").lower(), (BASE + "/default.asp").lower()):
            self._send(200, PAGE.format(content='<a href="prodtype.asp?numCategoryID=1">Products</a>'))
        else:
            self._send(404, "<html><body><h1>The page cannot be found</h1></body></html>")

    def checkout(self, script, q, page):
        vuln = MODE == "vuln" and page not in FIXED
        items = [i for i in q.get("stritems", "").split("z") if i]
        if not items:
            self._send(200, PAGE.format(content="<p>Your basket is empty.</p>"))
            return
        for item in items:
            if not re.fullmatch(r"[0-9]+", item):
                if vuln:
                    self._send(500, db_error(script, item))
                else:
                    self._send(200, PAGE.format(content="<p>Invalid basket contents.</p>"))
                return
        rows = "".join("<tr><td>Product %s</td><td>9.99</td></tr>" % i for i in items)
        self._send(200, PAGE.format(content="<table>%s</table><p>Order summary</p>" % rows))

    def popup(self, q):
        tag = q.get("strimagetag", "")
        shown = tag if MODE == "vuln" and "popup" not in FIXED else html.escape(tag, quote=True)
        content = '<center>%s<br><a href="javascript:window.close()">Close</a></center>' % shown
        self._send(200, PAGE.format(content=content))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
