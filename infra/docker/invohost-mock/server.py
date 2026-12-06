#!/usr/bin/env python3
"""INVOhost 3.4 mock — site.php 'id' / manuals.php 'search' SQL injection (CVE-2010-1336).

INVOhost 3.4 pastes the raw `id` GET value of site.php and the `search` value
of manuals.php into its MySQL queries and prints mysql_error() when a query
fails. The source is not published, so both contexts of `id` are emulated:

  numeric  SELECT * FROM pages WHERE id=<id>
  quoted   SELECT * FROM pages WHERE id='<id>'
  manuals  SELECT * FROM manuals WHERE title LIKE '%<search>%'

The SQL engine is emulated for the shapes the feed sends:
  * a plain number                                     → page content
  * 1 AND extractvalue(1,concat(0x7e,<a>*<b>))         → numeric context:
      "XPATH syntax error: '~<a×b>'" (MySQL 5.1+)
  * 1' AND extractvalue(1,concat(0x7e,<a>*<b>)) AND '1'='1
                                                       → quoted context: same
  * an unbalanced quote                                → "You have an error in
      your SQL syntax ... near '<rest>' at line 1"

Modes (INV_MODE):
  vuln      site.php id in numeric context, MySQL 5.1+, footer version 3.4.
  quoted    site.php id in quoted context.
  manuals   site.php id cast to an integer; only manuals.php search is injectable.
  mysql50   numeric context without EXTRACTVALUE (MySQL 5.0): only the quote
            syntax error shows.
  hidden    injectable but database errors are not printed (blank page):
            only the footer version (3.4) is left.
  patched   id cast to an integer, search escaped, footer version 3.5.
  reflect   honeypot (footer 3.5): echoes the raw parameters and prints a fake
            XPath error and a fake "SQL syntax" error quoting them, without
            evaluating anything.
INV_DIR (default "") is the install directory, e.g. "/invohost".
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("INV_MODE", "patched")
BASE = os.environ.get("INV_DIR", "").rstrip("/")
VERSION = "3.5" if MODE in ("patched", "reflect") else "3.4"

PAGES = {1: "<h2>Web Hosting Plans</h2><p>Shared, reseller and VPS hosting.</p>",
         2: "<h2>Contact us</h2><p>support@example.test</p>"}
MANUALS = ["Getting started with cPanel", "Configuring your mail client"]

HEADER = """<html>
<head><title>{title} - Web Hosting</title></head>
<body>
<div id="menu"><a href="site.php?id=1">Home</a> | <a href="manuals.php">Manuals</a> | <a href="faq.php">FAQ</a> | <a href="login.php">Client area</a></div>
"""
FOOTER = """<hr>
<div class="footer">Powered by INVOHOST version {ver} &copy; INVOhost</div>
</body></html>
"""

SYNTAX = ("You have an error in your SQL syntax; check the manual that corresponds to your "
          "MySQL server version for the right syntax to use near '%s' at line 1")
XPATH_NUM = re.compile(r"^\d+ AND extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)$", re.I)
XPATH_QUOTED = re.compile(r"^[^']*' AND extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\) AND '1'='1$", re.I)


class SqlError(Exception):
    pass


def xpath_or_missing(a, b):
    if MODE == "mysql50":
        raise SqlError("FUNCTION invohost.extractvalue does not exist")
    raise SqlError("XPATH syntax error: '~%d'" % (int(a) * int(b)))


def quoted_query(value, tail):
    m = XPATH_QUOTED.match(value)
    if m:
        xpath_or_missing(*m.groups())
    if value.count("'") % 2 == 1:
        raise SqlError(SYNTAX % (value.split("'", 1)[1] + "'" + tail))
    if "'" in value:
        raise SqlError(SYNTAX % value.split("'", 1)[1][:80])


def page_query(pid):
    if MODE == "quoted":
        quoted_query(pid, "")
        return PAGES.get(int(pid)) if pid.isdigit() else None
    m = XPATH_NUM.match(pid)
    if m:
        xpath_or_missing(*m.groups())
    if pid.isdigit():
        return PAGES.get(int(pid))
    if "'" in pid:
        raise SqlError(SYNTAX % pid[pid.index("'"):])
    raise SqlError(SYNTAX % re.sub(r"^\d+", "", pid).strip())


def manuals_query(search):
    quoted_query(search, "%'")
    return [t for t in MANUALS if search.lower() in t.lower()]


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
        self._send(200, HEADER.format(title=title) + content + FOOTER.format(ver=VERSION))

    def _sql_error(self, e):
        # mysql_query(...) or die(mysql_error()) — or a blank page when hidden.
        return self._send(200, HEADER.format(title="Error") + ("" if MODE == "hidden" else str(e)))

    def _reflect(self, value):
        esc = html.escape(value)
        return self._page("Search", "<p>You asked for %s</p>\n<p>XPATH syntax error: '~%s'</p>\n<p>%s</p>\n"
                          % (esc, esc, SYNTAX % esc))

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        if not path.startswith(BASE + "/"):
            return self._send(404, "Not found", "text/plain")
        page = path[len(BASE):]
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if page in ("/", "/index.php", "/site.php"):
            pid = params.get("id", "1")
            if MODE == "reflect" and "id" in params:
                return self._reflect(pid)
            if MODE in ("patched", "manuals"):
                m = re.match(r"\d+", pid)
                content = PAGES.get(int(m.group(0)) if m else 0)
            else:
                try:
                    content = page_query(pid)
                except SqlError as e:
                    return self._sql_error(e)
            return self._page("Home", content or "<p>Page not found.</p>")
        if page == "/manuals.php":
            search = params.get("search", "")
            if MODE == "reflect" and search:
                return self._reflect(search)
            if MODE == "patched":
                items = [t for t in MANUALS if search.lower() in t.lower()]
            else:
                try:
                    items = manuals_query(search)
                except SqlError as e:
                    return self._sql_error(e)
            lis = "".join("<li>%s</li>" % t for t in items) or "<li>No manual found.</li>"
            return self._page("Manuals", "<ul>%s</ul>\n" % lis)
        return self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
