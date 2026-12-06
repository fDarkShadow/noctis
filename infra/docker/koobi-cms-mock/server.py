#!/usr/bin/env python3
"""Dream4 Koobi CMS (PHP + MySQL) mock — CVE-2005-1373.

index.php splices p (page name) and q (search words) into MySQL queries:
    SELECT * FROM koobi_content WHERE c_name='<p>' LIMIT 1
    SELECT * FROM koobi_content WHERE c_text LIKE '%<q>%'
and prints its KOOBI-ERROR page with the MySQL error when a query fails.

KOOBI_MODE:
  vuln      values spliced raw, MySQL >= 5.1: a constant EXTRACTVALUE in the
            WHERE clause fails with "XPATH syntax error: '~<value>'", a stray
            quote gives the MySQL syntax error quoting what follows it.
  vuln_old  same, MySQL 5.0: no EXTRACTVALUE ("FUNCTION ... does not exist"),
            only the syntax-error branch applies.
  patched   values escaped (addslashes): never an SQL error, the page / search
            result just shows nothing found (HTML-encoded value).
  echo      not Koobi: a catch-all 200 page echoing the decoded URL raw.
  generic   not Koobi: another PHP app with the same index.php?p= / ?q= SQL
            injection (MySQL >= 5.1) and a plain error page, no Koobi branding —
            this CVE must not be reported.
KOOBI_CONTEXT: "numeric" splices p unquoted (WHERE c_id=<p>) — an unknown
  word is then an "Unknown column" error, a stray quote a syntax error.
KOOBI_DIR: install dir (default "" = web root; e.g. /koobi).
KOOBI_FIXED: comma list of parameters (p, q) that behave as patched in vuln
  modes — to exercise one vector at a time.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote

from mocklib import serve

MODE = os.environ.get("KOOBI_MODE", "patched")
BASE = os.environ.get("KOOBI_DIR", "")
CONTEXT = os.environ.get("KOOBI_CONTEXT", "quoted")
FIXED = {x.strip() for x in os.environ.get("KOOBI_FIXED", "").lower().split(",") if x.strip()}

PAGE = """<html><head><title>Koobi CMS</title>
<meta name="generator" content="Koobi CMS 4.2.3 - dream4"></head>
<body>
<div id="content">{content}</div>
<div id="footer">powered by <a href="http://www.dream4.de">Koobi</a> &copy; dream4</div>
</body></html>
"""

MYSQL_SYNTAX = ("You have an error in your SQL syntax; check the manual that corresponds "
                "to your MySQL server version for the right syntax to use near '%s' at line 1")

XV = re.compile(r"extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)", re.I)


GENERIC_PAGE = """<html><head><title>My Site</title></head>
<body><div>{content}</div></body></html>
"""


def _page():
    return GENERIC_PAGE if MODE == "generic" else PAGE


def koobi_error(query, err):
    if MODE == "generic":
        return GENERIC_PAGE.format(content="<b>Database error:</b> %s<br>\n" % err)
    return PAGE.format(content=(
        "<b>KOOBI-ERROR</b><br>\n<b>SQL-Error:</b> %s<br>\n<b>SQL-Query:</b> %s<br>\n"
        % (err, query)))


def run_numeric(value, suffix):
    """Emulate MySQL on  WHERE c_id=<value><suffix>  (unquoted context)."""
    if re.fullmatch(r"\d+", value):
        return None
    m = XV.fullmatch(value)
    if m:
        if MODE == "vuln_old":
            return "FUNCTION koobi.extractvalue does not exist"
        return "XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2)))
    if "'" in value:
        return MYSQL_SYNTAX % (value[value.index("'"):] + suffix)[:80]
    if re.fullmatch(r"[A-Za-z_]\w*", value):
        return "Unknown column '%s' in 'where clause'" % value
    return MYSQL_SYNTAX % (value + suffix)[:80]


def run_query(prefix, value, suffix):
    """Emulate MySQL on  prefix + "'" + value + "'" + suffix  (quoted context).

    Returns None (query ran, no row) or the MySQL error text."""
    if "'" not in value:
        return None  # the value stays a string literal
    m = XV.search(value)
    if m and re.fullmatch(r"[^']*' AND extractvalue\(1,concat\(0x7e,\d+\*\d+\)\) AND '1'='1",
                          value, re.I):
        if MODE == "vuln_old":
            return "FUNCTION koobi.extractvalue does not exist"
        # constant expression: evaluated while the query is prepared
        return "XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2)))
    # the literal closes at the first quote, the parser fails on what follows
    rest = value[value.index("'") + 1:] + "'" + suffix
    return MYSQL_SYNTAX % rest[:80]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=iso-8859-1"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Server", "Apache/2.0.54 (Unix) PHP/4.3.11")
        self.send_header("X-Powered-By", "PHP/4.3.11")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}

        if MODE == "echo":
            self._send(200, PAGE.format(content="<p>Requested: " + unquote(self.path) + "</p>"))
            return

        if u.path in (BASE + "/index.php", BASE + "/") or (BASE == "" and u.path == "/"):
            self.index(q)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()

    def index(self, q):
        vuln = MODE in ("vuln", "vuln_old", "generic")
        if "q" in q:
            val = q["q"]
            prefix, suffix = "SELECT * FROM koobi_content WHERE c_text LIKE '%", "%'"
            raw = vuln and "q" not in FIXED
            if raw:
                err = run_query(prefix, val, suffix)
                if err:
                    self._send(200, koobi_error(prefix + val + suffix, err))
                    return
            self._send(200, _page().format(content="<h2>Suche</h2><p>Keine Treffer f&uuml;r &quot;%s&quot;.</p>"
                                        % html.escape(val)))
            return
        if "p" in q:
            val = q["p"]
            prefix, suffix = "SELECT * FROM koobi_content WHERE c_name='", "' LIMIT 1"
            raw = vuln and "p" not in FIXED
            if raw and CONTEXT == "numeric":
                err = run_numeric(val, " LIMIT 1")
                if err:
                    self._send(200, koobi_error("SELECT * FROM koobi_content WHERE c_id=" + val + " LIMIT 1", err))
                    return
            elif raw:
                err = run_query(prefix, val, suffix)
                if err:
                    self._send(200, koobi_error(prefix + val + suffix, err))
                    return
            self._send(200, _page().format(content="<p>Die Seite &quot;%s&quot; wurde nicht gefunden.</p>"
                                        % html.escape(val)))
            return
        if MODE == "generic":
            self._send(200, GENERIC_PAGE.format(content="<h1>Welcome</h1>"))
            return
        self._send(200, _page().format(content='<h1>Willkommen</h1><a href="index.php?p=news">News</a>'))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
