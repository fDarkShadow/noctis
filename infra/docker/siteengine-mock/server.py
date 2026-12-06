#!/usr/bin/env python3
"""Mock for CVE-2010-4357 — SiteEngine 7.1 comments.php module SQL injection.

SiteEngine (Boka, commercial PHP CMS) builds the comments page query from the module
parameter, unescaped, as a table name:
    SELECT ... FROM boka_<module> m, boka_<module>class c WHERE ... id=<id> ...
The public exploits (EDB-15612) send
    comments.php?id=1&module=news m,boka_newsclass c where 1=2 union select 1,2,X,...#
and read X, the 3rd column, back as the article title. The column count depends on the
edition: news 26/27/38, newstopic 27/38/39 in the published payloads.
A tiny evaluator emulates MySQL for the injected tail: 1=2 UNION SELECT of literals
(0x hex, integers, a*b, CONCAT()) and EXTRACTVALUE(1,CONCAT(0x7e,...)) in WHERE.

Env:
  SITEENGINE_MODE    vuln | patched (module limited to the known module names) |
                     reflect (patched, and the raw module value is printed in the page)
  SITEENGINE_DIR     install sub-directory, e.g. /SiteEngine
  SITEENGINE_VERSION version in the footer/meta (empty: "Powered by SiteEngine" only)
  SITEENGINE_LAYOUT  <table><columns> of the comments query, e.g. news27, newstopic39
  SITEENGINE_ERRORS  1: database errors are printed (MySQL error text), 0: generic page
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SITEENGINE_MODE", "patched")
BASE = os.environ.get("SITEENGINE_DIR", "").rstrip("/")
VERSION = os.environ.get("SITEENGINE_VERSION", "")
_lay = re.fullmatch(r"([a-z]+?)(\d+)", os.environ.get("SITEENGINE_LAYOUT", "news27"))
LAYOUT_TABLE, LAYOUT_COLS = _lay.group(1), int(_lay.group(2))
ERRORS = os.environ.get("SITEENGINE_ERRORS", "0") == "1"
MODULES = ("news", "newstopic", "product", "download")
TABLES = {"boka_news", "boka_newsclass", "boka_newstopic", "boka_newstopicclass",
          "boka_members"}

VTXT = (" " + VERSION) if VERSION else ""
TOP = ("<html><head><meta http-equiv=\"Content-Type\" content=\"text/html; charset=gbk\" />"
       "<meta name=\"keywords\" content=\"Boka SiteEngine" + VTXT + "\" />"
       "<title>{title} - My Company</title></head><body>\n")
BOTTOM = ("<div id=\"footer\">Copyright &copy; 2010 My Company. "
          "Powered by SiteEngine" + VTXT + "</div></body></html>\n")


class SqlError(Exception):
    pass


def split_top(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    out.append(cur)
    return [x.strip() for x in out]


def ev(e):
    e = e.strip()
    m = re.fullmatch(r"(?i)concat\((.*)\)", e, re.S)
    if m:
        return "".join(ev(x) for x in split_top(m.group(1)))
    m = re.fullmatch(r"0x([0-9a-fA-F]+)", e)
    if m and len(m.group(1)) % 2 == 0:
        return bytes.fromhex(m.group(1)).decode("latin1")
    m = re.fullmatch(r"(-?\d+)\s*\*\s*(-?\d+)", e)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    if re.fullmatch(r"-?\d+", e):
        return e
    raise SqlError("You have an error in your SQL syntax; check the manual that "
                   "corresponds to your MySQL server version for the right syntax to use "
                   "near '" + e[:40] + "' at line 1")


def run_query(module, aid):
    """Title of the comments query with module pasted in as the table name."""
    sql = ("SELECT m.*, c.classname FROM boka_" + module + " m, boka_" + module
           + "class c WHERE m.classid=c.classid AND m.id=" + aid)
    m = re.fullmatch(r"(?is)SELECT m\.\*, c\.classname FROM (\w+) m,\s*(\w+) c\s*"
                     r"where\s+(.*?)#.*", sql)
    if m is None:
        if module in MODULES:
            return "Welcome to our website" if module == LAYOUT_TABLE and aid == "1" else None
        raise SqlError("You have an error in your SQL syntax near '" + module[:40] + "'")
    for t in (m.group(1), m.group(2)):
        if t not in TABLES:
            raise SqlError("Table 'siteengine." + t + "' doesn't exist")
    where = m.group(3).strip()
    x = re.fullmatch(r"(?is)extractvalue\(\s*1\s*,\s*(.*)\)", where)
    if x:
        val = ev(x.group(1))
        raise SqlError("XPATH syntax error: '" + val[:32] + "'")
    u = re.fullmatch(r"(?is)1\s*=\s*2\s+union\s+(?:all\s+)?select\s+(.*?)"
                     r"(?:\s+from\s+(\w+))?", where)
    if not u:
        raise SqlError("You have an error in your SQL syntax near '" + where[:40] + "'")
    if u.group(2) and u.group(2) not in TABLES:
        raise SqlError("Table 'siteengine." + u.group(2) + "' doesn't exist")
    cols = split_top(u.group(1))
    # m.* + c.classname: the column count is fixed by the edition's table
    if m.group(1) != "boka_" + LAYOUT_TABLE or len(cols) != LAYOUT_COLS:
        raise SqlError("The used SELECT statements have a different number of columns")
    vals = [ev(c) for c in cols]
    # the page reuses the row in later queries (comment list by id, class by classid):
    # a non-numeric value there breaks them, as on the real site
    for i, v in enumerate(vals):
        if i != 2 and not re.fullmatch(r"-?\d+", v):
            raise SqlError("Unknown column '" + v[:40] + "' in 'where clause'")
    return vals[2]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def comments(self, title, extra=""):
        return (TOP.format(title=title) + "<h2>" + title + "</h2>" + extra
                + "<div class=\"comments\">No comments yet.</div>"
                "<form method=\"post\" action=\"comments.php\">"
                "<textarea name=\"content\"></textarea></form>" + BOTTOM)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path in (BASE + "/", BASE + "/index.php"):
            return self._send(200, TOP.format(title="Home") + "<p>Latest news</p>" + BOTTOM)
        if url.path != BASE + "/comments.php":
            return self._send(404, "<h1>Not Found</h1>")
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        module = q.get("module", ["news"])[0]
        aid = q.get("id", ["0"])[0]
        if MODE in ("patched", "reflect"):
            if module not in MODULES or not aid.isdigit():
                extra = ("<p>Unknown module: " + module + "</p>") if MODE == "reflect" else ""
                return self._send(200, TOP.format(title="Error") + "<p>Parameter error</p>"
                                  + extra + BOTTOM)
            title = "Welcome to our website" if module == LAYOUT_TABLE and aid == "1" else None
        else:
            try:
                title = run_query(module, aid)
            except SqlError as e:
                if ERRORS:
                    return self._send(200, "<b>MySQL Query Error</b><br>Error: " + str(e)
                                      + "<br>Errno.: 1105")
                return self._send(200, TOP.format(title="Error")
                                  + "<p>System busy, please try again later.</p>" + BOTTOM)
        if title is None:
            return self._send(200, TOP.format(title="Error") + "<p>Record not found</p>" + BOTTOM)
        return self._send(200, self.comments(title))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
