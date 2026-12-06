#!/usr/bin/env python3
"""Artifectx xClassified 1.2 mock — ads.php 'catid' SQL injection (CVE-2014-4741).

xClassified 1.2 pastes the raw `catid` GET value of ads.php into its ad
listing query and prints mysql_error() when the query fails. The source of
the application is no longer published, so the context of the value (bare
number or inside quotes) is not known: both are emulated.

  numeric  SELECT * FROM ads WHERE catid=<catid> ORDER BY id DESC
  quoted   SELECT * FROM ads WHERE catid='<catid>' ORDER BY id DESC

The SQL engine is emulated for the shapes the feed sends:
  * a plain number                                       → ad list
  * 1 AND extractvalue(1,concat(0x7e,(SELECT <a>*<b>)))  → numeric context:
      "XPATH syntax error: '~<a×b>'" (MySQL 5.1+)
  * 1' AND extractvalue(1,concat(0x7e,(SELECT <a>*<b>))) AND '1'='1
                                                         → quoted context: same
  * an unbalanced quote                                  → "You have an error in
      your SQL syntax ... near '<rest>' at line 1"
Anything else that is not a number gives a generic syntax error in numeric
context, and an empty list (string compare) in quoted context.

Modes (XC_MODE):
  vuln      numeric context, MySQL 5.1+.
  quoted    quoted context, MySQL 5.1+.
  mysql50   numeric context, but the database has no EXTRACTVALUE (MySQL 5.0):
            only the quote syntax error shows.
  patched   catid cast to an integer: never an SQL error.
  reflect   honeypot: echoes the raw catid and prints a fake XPath error and a
            fake "SQL syntax" error quoting it, without evaluating anything.
XC_DIR (default "") is the install directory, e.g. "/classifieds".
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("XC_MODE", "patched")
BASE = os.environ.get("XC_DIR", "").rstrip("/")

ADS = {1: ["Mountain bike, barely used", "Oak dining table"], 2: ["2-room flat for rent"]}

HEADER = """<html>
<head><title>{title} - xClassified Web</title>
<link rel="stylesheet" href="style.css" type="text/css"></head>
<body>
<table width="100%"><tr><td><a href="index.php">Home</a> | <a href="ads.php">Browse</a> | <a href="login.php">Login</a></td></tr></table>
"""
FOOTER = """<hr>
<div class="footer">Powered by <a href="http://www.artifectx.com/">xClassified Web</a> 1.2 &copy; Artifectx</div>
</body></html>
"""

SYNTAX = ("You have an error in your SQL syntax; check the manual that corresponds to your "
          "MySQL server version for the right syntax to use near '%s' at line 1")
XPATH_NUM = re.compile(r"^\d+ AND extractvalue\(1,concat\(0x7e,\(SELECT (\d+)\*(\d+)\)\)\)$", re.I)
XPATH_QUOTED = re.compile(r"^\d+' AND extractvalue\(1,concat\(0x7e,\(SELECT (\d+)\*(\d+)\)\)\) AND '1'='1$", re.I)


class SqlError(Exception):
    pass


def xpath_or_missing(a, b):
    if MODE == "mysql50":
        raise SqlError("FUNCTION xclassified.extractvalue does not exist")
    raise SqlError("XPATH syntax error: '~%d'" % (int(a) * int(b)))


def run_query(catid):
    """Return the ad titles for catid, or raise SqlError like MySQL would."""
    tail = " ORDER BY id DESC"
    if MODE == "quoted":
        m = XPATH_QUOTED.match(catid)
        if m:
            xpath_or_missing(*m.groups())
        if catid.count("'") % 2 == 1:
            # '<catid>' — the first injected quote closes the string; MySQL
            # reports the text after it.
            rest = catid.split("'", 1)[1]
            raise SqlError(SYNTAX % (rest + "'" + tail))
        if "'" in catid:
            raise SqlError(SYNTAX % catid.split("'", 1)[1][:80])
        return ADS.get(int(catid), []) if catid.isdigit() else []
    m = XPATH_NUM.match(catid)
    if m:
        xpath_or_missing(*m.groups())
    if catid.isdigit():
        return ADS.get(int(catid), [])
    if "'" in catid:
        raise SqlError(SYNTAX % (catid[catid.index("'"):] + tail))
    raise SqlError(SYNTAX % (re.sub(r"^\d+", "", catid).strip() + tail))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, title, content):
        self._send(200, HEADER.format(title=title) + content + FOOTER)

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        if not path.startswith(BASE + "/"):
            return self._send(404, "Not found", "text/plain")
        page = path[len(BASE):]
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if page in ("/", "/index.php"):
            return self._page("Home", "<h2>Welcome to xClassified Web</h2>\n"
                              "<ul><li><a href=\"ads.php?catid=1\">For sale</a></li>"
                              "<li><a href=\"ads.php?catid=2\">Real estate</a></li></ul>\n")
        if page != "/ads.php":
            return self._send(404, "Not found", "text/plain")
        catid = params.get("catid", "1")
        if MODE == "patched":
            m = re.match(r"\d+", catid)
            ads = ADS.get(int(m.group(0)) if m else 0, [])
        elif MODE == "reflect":
            esc = html.escape(catid)
            return self._page("Ads", "<p>Category %s</p>\n<p>XPATH syntax error: '~%s'</p>\n<p>%s</p>\n"
                              % (esc, esc, SYNTAX % esc))
        else:
            try:
                ads = run_query(catid)
            except SqlError as e:
                # mysql_query(...) or die(mysql_error())
                return self._send(200, HEADER.format(title="Ads") + str(e))
        items = "".join("<li>%s</li>" % t for t in ads) or "<li>No ads in this category.</li>"
        return self._page("Ads", "<ul>%s</ul>\n" % items)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
