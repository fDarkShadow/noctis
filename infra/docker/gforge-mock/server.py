#!/usr/bin/env python3
"""GForge 4.5 mock — 'offset' stacked-query SQL injection (CVE-2008-6189).

GForge up to 4.5.20 (www/include/database-pgsql.php) builds
    <query> LIMIT $limit OFFSET $offset
from the raw `offset` GET parameter and runs it with pg_exec(), which accepts
several statements and returns the result of the LAST one:
  * news/index.php prints each row as
      <a href="/forum/forum.php?forum_id=<forum_id>"><img ...> &nbsp;<summary></a>
    (or "No News Found" + pg error text when the query fails / returns 0 rows);
  * new/index.php prints each row's group_name as <strong><group_name></strong>;
  * top/topusers.php prints each row's user_name in its ranking table (or an
    "Information not available" error page when the query fails / is empty).
GForge 4.6 b1 .. 4.7 rc2 read offset with getIntFromRequest() in news/ and
new/, but top/topusers.php still passes the raw string to db_query().
GForge 4.5.21 forces a non-numeric offset to 0 (is_numeric() in
news/index.php and db_query()), so a stacked statement never runs.

The SQL engine is emulated: only `select <expr> as <alias>, ...` is evaluated,
where <expr> is `||`-joined chr(<n>), cast(<a>*<b> as text) and integer
literals. Anything else answers like a PostgreSQL syntax error.

Modes (GFORGE_MODE):
  vuln     4.5.19 — stacked statement runs.
  patched  4.5.21 — offset forced to 0.
  blanket  patched, plus the raw query string reflected in an HTML comment
           (reflection trap: the computed product must not appear).
  nonews   vuln with $sys_use_news off: /news/ answers "disabled", so only the
           new/index.php fallback can prove the flaw.
  v46      4.6 / 4.7 pre-release: news/ and new/ cast offset to int, only
           top/topusers.php is injectable.
GFORGE_DIR (default "") is the install directory, e.g. "/gforge".
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("GFORGE_MODE", "patched")
BASE = os.environ.get("GFORGE_DIR", "").rstrip("/")
VULN = MODE in ("vuln", "nonews", "v46")

HEAD = ("<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\">\n"
        "<html><head><title>GForge: {title}</title>\n"
        "<link rel=\"stylesheet\" type=\"text/css\" href=\"/themes/gforge/styles/gforge.css\" />"
        "</head><body>\n<div class=\"gforge\">GForge</div>\n")
FOOT = ("\n<div class=\"footer\">Powered By GForge Collaborative Development "
        "Environment</div></body></html>\n")

NEWS = [  # (forum_id, summary) — news_bytes rows, approved, newest first
    (101, "GForge 4.5.19 released"),
    (97, "Site maintenance this weekend"),
    (88, "New project hosting policy"),
]
TOPUSERS = [  # user_metric ranking
    {"ranking": "1", "user_name": "admin", "realname": "Site Admin", "metric": "12.5", "old_ranking": "2"},
]
RELEASES = [  # releases shown by /new/
    {"group_id": 5, "group_name": "Noctis Demo", "unix_group_name": "demo",
     "user_name": "admin", "module_name": "demo", "release_version": "1.0"},
]

PG_SYNTAX = ("ERROR:  syntax error at or near \"{tok}\"")


class SqlError(Exception):
    pass


def eval_expr(expr):
    out = []
    for term in expr.split("||"):
        t = term.strip()
        m = re.fullmatch(r"chr\(\s*(\d+)\s*\)", t, re.I)
        if m:
            out.append(chr(int(m.group(1))))
            continue
        m = re.fullmatch(r"cast\(\s*\(?\s*(\d+)\s*\*\s*(\d+)\s*\)?\s+as\s+text\s*\)", t, re.I)
        if m:
            prod = int(m.group(1)) * int(m.group(2))
            if prod > 2147483647:
                raise SqlError("ERROR:  integer out of range")
            out.append(str(prod))
            continue
        if re.fullmatch(r"\d+", t):
            out.append(t)
            continue
        raise SqlError(PG_SYNTAX.format(tok=t[:20]))
    return "".join(out)


def run_select(stmt):
    """Evaluate `select <expr> as <alias>, ...` -> one row dict."""
    m = re.fullmatch(r"\s*select\s+(.+?)\s*;?\s*", stmt, re.I | re.S)
    if not m:
        raise SqlError(PG_SYNTAX.format(tok=stmt.strip()[:20]))
    row = {}
    for col in m.group(1).split(","):
        cm = re.fullmatch(r"\s*(.+?)\s+as\s+([a-z_]+)\s*", col, re.I | re.S)
        if not cm:
            raise SqlError(PG_SYNTAX.format(tok=col.strip()[:20]))
        row[cm.group(2).lower()] = eval_expr(cm.group(1))
    return row


def int_from_request(v):
    """4.6 getIntFromRequest(): (int) when is_numeric, else 0."""
    return v if re.fullmatch(r"\s*\d+\s*", v or "") else "0"


def db_query(default_rows, offset):
    """database-pgsql.php db_query(): returns the rows of the LAST statement."""
    if not VULN and not re.fullmatch(r"\d+", offset or ""):
        offset = "0"  # 4.5.21: !is_numeric($offset) -> 0
    parts = (offset or "0").split(";")
    if len(parts) == 1:
        if not re.fullmatch(r"\s*\d*\s*", parts[0]):
            raise SqlError(PG_SYNTAX.format(tok=parts[0][:20]))
        return default_rows[int(parts[0] or 0):]
    rows = default_rows
    for stmt in parts[1:]:
        if stmt.strip():
            rows = [run_select(stmt)]
    return rows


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

    def news(self, q, raw_query):
        if MODE == "nonews":
            return HEAD.format(title="Error") + "<h2>Feature disabled</h2>" + FOOT
        out = HEAD.format(title="News") + "<p>Choose a News item and you can browse, search, and post messages.</p>\n"
        rows = [{"forum_id": str(f), "summary": s} for f, s in NEWS]
        try:
            off = q.get("offset", "")
            rows = db_query(rows, int_from_request(off) if MODE == "v46" else off)
            err = ""
        except SqlError as e:
            rows, err = [], str(e)
        if not rows:
            out += "<h2>No News Found</h2>\n<p>No items were found</p>" + html.escape(err)
        else:
            out += '<table width="100%" border="0"><tr><td valign="top">'
            for r in rows[:50]:
                out += ('\n<a href="/forum/forum.php?forum_id=%s"><img src="/themes/gforge/images/ic/cfolder15.png"'
                        ' width="15" height="13" border="0" /> &nbsp;%s</a> \n<br />'
                        % (r.get("forum_id", ""), r.get("summary", "")))
            out += "</td></tr></table>"
        if MODE == "blanket":
            out += "<!-- " + raw_query + " -->"
        return out + FOOT

    def new(self, q, raw_query):
        out = HEAD.format(title="New File Releases")
        try:
            off = q.get("offset", "")
            rows = db_query(RELEASES, int_from_request(off) if MODE == "v46" else off)
            err = ""
        except SqlError as e:
            rows, err = [], str(e)
        if not rows:
            out += html.escape(err) + "<h1>No new releases found.</h1>"
        else:
            out += '<table width="100%" cellpadding="0" cellspacing="0" border="0">\n'
            for r in rows[:20]:
                out += ('<tr valign="top"><td colspan="2"><a href="/projects/%s/"><strong>%s</strong></a>\n'
                        '</td><td nowrap="nowrap"><em>Released by: <a href="/users/%s/">%s</a></em></td></tr>\n'
                        % (r.get("unix_group_name", ""), r.get("group_name", ""),
                           r.get("user_name", ""), r.get("user_name", "")))
            out += "</table>"
        if MODE == "blanket":
            out += "<!-- " + raw_query + " -->"
        return out + FOOT

    def topusers(self, q, raw_query):
        try:
            rows = db_query(TOPUSERS, q.get("offset", ""))
            err = ""
        except SqlError as e:
            rows, err = [], str(e)
        if not rows:
            return (HEAD.format(title="Exiting with error") + "<h2>Information not available</h2>"
                    "<p>Information about this top list is not available. " + html.escape(err) + "</p>" + FOOT)
        out = HEAD.format(title="Top users") + "<h1>Highest Ranked Users</h1>\n<table>"
        for i, r in enumerate(rows):
            out += ('<tr class="bgcolor-%s"><td>&nbsp;&nbsp;%s</td><td><a href="/users/%s/">%s</a></td>'
                    '<td>%s</td></td><td align="right">%s&nbsp;&nbsp;&nbsp;</td></tr>\n'
                    % ("white" if i % 2 else "grey", r.get("ranking", ""), r.get("user_name", ""),
                       r.get("user_name", ""), r.get("realname", ""), r.get("metric", "")))
        out += "</table>"
        if MODE == "blanket":
            out += "<!-- " + raw_query + " -->"
        return out + FOOT

    def do_GET(self):
        parts = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
        path = parts.path
        if not path.startswith(BASE + "/"):
            self._send(404, "<h1>Not Found</h1>")
            return
        rel = path[len(BASE):]
        if rel in ("/news/", "/news/index.php"):
            self._send(200, self.news(q, parts.query))
        elif rel in ("/new/", "/new/index.php"):
            self._send(200, self.new(q, parts.query))
        elif rel == "/top/topusers.php":
            self._send(200, self.topusers(q, parts.query))
        elif rel in ("/", "/index.php"):
            self._send(200, HEAD.format(title="Welcome") + "<p>Welcome to GForge</p>" + FOOT)
        else:
            self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
