#!/usr/bin/env python3
"""SoftBB 0.1.3 (PHP + MySQL) mock — CVE-2014-9560 (SQLi) and CVE-2014-9561 (XSS).

redir_last_post_list.php splices the "post" parameter into a MySQL query and,
when the query fails, prints the MySQL error with the query text unescaped:
    SELECT * FROM softbb_posts WHERE post_id=<post>

SOFTBB_MODE:
  vuln      post spliced raw, MySQL >= 5.1: a constant EXTRACTVALUE fails with
            "XPATH syntax error: '~<value>'", a stray quote gives the MySQL
            syntax error quoting what follows it; failed query printed raw.
  vuln_old  same, MySQL 5.0 (no EXTRACTVALUE): only the syntax-error branch.
  vuln_xss  post cast to an integer in the query (no SQL error) but printed raw
            in the page ("Post <post> not found") — XSS only.
  patched   post cast to an integer and HTML-escaped when printed.
  echo      not an exact SoftBB script: catch-all 200 page for any path, with
            the SoftBB footer, echoing the decoded URL raw.
  generic   not SoftBB: another PHP app with a redir_last_post_list.php of the
            same SQL injection, own tables and no SoftBB branding.
SOFTBB_CONTEXT: "quoted" splices post inside quotes (post_id='<post>');
  default "numeric".
SOFTBB_DIR: install dir (default "" = web root; e.g. /softbb).
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote

from mocklib import serve

MODE = os.environ.get("SOFTBB_MODE", "patched")
BASE = os.environ.get("SOFTBB_DIR", "")
CONTEXT = os.environ.get("SOFTBB_CONTEXT", "numeric")

PAGE = """<html><head><title>{title} - SoftBB</title></head>
<body>
<div id="content">{content}</div>
<div class="footer">Copyright SoftBB 0.1.3</div>
</body></html>
"""
GENERIC_PAGE = "<html><head><title>Board</title></head><body><div>{content}</div></body></html>"

MYSQL_SYNTAX = ("You have an error in your SQL syntax; check the manual that corresponds "
                "to your MySQL server version for the right syntax to use near '%s' at line 1")
XV = re.compile(r"extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)", re.I)


def xv_error(m):
    if MODE == "vuln_old":
        return "FUNCTION softbb.extractvalue does not exist"
    return "XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2)))


def run_numeric(value):
    if re.fullmatch(r"\d+", value):
        return None
    m = XV.search(value)
    if m and re.fullmatch(r"\d+ AND extractvalue\(1,concat\(0x7e,\d+\*\d+\)\)", value, re.I):
        return xv_error(m)
    if "'" in value:
        return MYSQL_SYNTAX % value[value.index("'"):][:80]
    return MYSQL_SYNTAX % value[:80]


def run_quoted(value):
    if "'" not in value:
        return None
    m = XV.search(value)
    if m and re.fullmatch(r"[^']*' AND extractvalue\(1,concat\(0x7e,\d+\*\d+\)\) AND '1'='1",
                          value, re.I):
        return xv_error(m)
    rest = value[value.index("'") + 1:] + "'"
    return MYSQL_SYNTAX % rest[:80]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=iso-8859-1"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        if MODE == "echo":
            self._send(200, PAGE.format(title="Index", content="<p>Requested: " + unquote(self.path) + "</p>"))
            return
        if u.path == BASE + "/redir_last_post_list.php":
            self.show(q.get("post", ""))
        elif u.path in (BASE + "/", BASE + "/index.php"):
            page = GENERIC_PAGE if MODE == "generic" else PAGE
            self._send(200, page.format(title="Forum", content='<a href="redir_last_post_list.php?post=1">Last post</a>'))
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()

    def show(self, val):
        if MODE in ("vuln", "vuln_old", "generic"):
            err = run_quoted(val) if CONTEXT == "quoted" else run_numeric(val)
            if err:
                shown = "'" + val + "'" if CONTEXT == "quoted" else val
                if MODE == "generic":
                    self._send(200, GENERIC_PAGE.format(content="Database error: %s<br>Query: SELECT * FROM forum_msgs WHERE id=%s" % (err, shown)))
                else:
                    self._send(200, PAGE.format(title="Error", content=(
                        "<b>MySQL error:</b> %s<p>Query: SELECT * FROM softbb_posts WHERE post_id=%s" % (err, shown))))
                return
        if MODE == "generic":
            self._send(200, GENERIC_PAGE.format(content="<p>Nothing found.</p>"))
            return
        n = re.match(r"\d*", val).group(0) or "0"
        if MODE == "vuln_xss":
            self._send(200, PAGE.format(title="Post", content="<p>Post %s not found.</p>" % val))
        else:
            self._send(200, PAGE.format(title="Post", content="<p>Post %s not found.</p>" % html.escape(n if MODE == "patched" else val)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
