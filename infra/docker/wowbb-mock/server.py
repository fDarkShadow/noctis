#!/usr/bin/env python3
"""WowBB mock — CVE-2005-1554 (view_user.php sort_by SQL injection).

Emulates view_user.php?list=1&letter=<l>&sort_by=<s>, the member list, which
puts `sort_by` unfiltered into the ORDER BY clause of
    SELECT user_id, user_name, user_joined, user_posts FROM wowbb_users
    WHERE user_name LIKE '<letter>%' ORDER BY <sort_by> ASC
and prints WowBB's "Invalid SQL query: SELECT ..." page (forum footer kept)
when the query fails. Query outcomes reproduced on MariaDB 10.11 and MySQL 8.0:
  - `IF(a+b=s,1,(SELECT 1 UNION SELECT 2))` fails ("Subquery returns more than
    1 row") whenever a+b != s, even when no row matches;
  - a stray quote is a syntax error; a known column name is valid.

WOWBB_MODE:
  vuln         WowBB 1.62 on MySQL 4.1+ — boolean branch (QoD 97).
  vuln_mysql40 WowBB 1.62 on MySQL 4.0 (no subqueries: any SELECT inside
               sort_by is a syntax error) — quote branch (QoD 75).
  anyerror     not vulnerable: errors on every sort_by value (sort_by=1 too)
               but not on the default list — must stay clean.
  alwayserror  not vulnerable: a broken install whose member list always
               prints the SQL error, control included — must stay clean.
  patched      sort_by restricted to known columns (anything else falls back
               to the default user_name sort) — must stay clean.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("WOWBB_MODE", "patched")
PAGES = {"/view_user.php", "/wowbb/view_user.php", "/forum/view_user.php"}
COLUMNS = {"user_name", "user_joined", "user_posts", "user_id"}

BOOL_RE = re.compile(r"^IF\((\d+)\+(\d+)=(\d+),1,\(SELECT 1 UNION SELECT 2\)\)$", re.I)

HEAD = ("<HTML><HEAD><TITLE>WowBB Forums</TITLE>"
        "<LINK REL=\"stylesheet\" HREF=\"templates/default/style.css\"></HEAD><BODY>\n"
        "<TABLE WIDTH=\"100%\"><TR><TD CLASS=\"title\">Members</TD></TR></TABLE>\n")
FOOT = ("<P ALIGN=\"center\" CLASS=\"small\">Powered by <A HREF=\"http://www.wowbb.com/\" "
        "TITLE=\"WowBB Forum Software - Bulletin Board\">WowBB 1.62</A></P></BODY></HTML>\n")
ROWS = ("<TABLE><TR><TD>admin</TD><TD>12</TD></TR>"
        "<TR><TD>bob</TD><TD>3</TD></TR></TABLE>\n")


def query_error(sort_by):
    """MySQL error text for `... ORDER BY <sort_by> ASC`, or None when valid."""
    if MODE == "anyerror":
        return "Unknown column '%s' in 'order clause'" % sort_by[:40]
    if sort_by in COLUMNS or re.fullmatch(r"[1-4]", sort_by):
        return None
    m = BOOL_RE.match(sort_by)
    if m and MODE != "vuln_mysql40":
        if int(m.group(1)) + int(m.group(2)) != int(m.group(3)):
            return "Subquery returns more than 1 row"
        return None
    return ("You have an error in your SQL syntax; check the manual that corresponds "
            "to your MySQL server version for the right syntax to use near '%s ASC' at line 1"
            % sort_by[:40])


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

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path not in PAGES:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        qs = parse_qs(url.query, keep_blank_values=True)
        letter = qs.get("letter", [""])[0]
        sort_by = qs.get("sort_by", ["user_name"])[0]
        if MODE == "patched" and sort_by not in COLUMNS and not re.fullmatch(r"[1-4]", sort_by):
            sort_by = "user_name"
        query = ("SELECT user_id, user_name, user_joined, user_posts FROM wowbb_users "
                 "WHERE user_name LIKE '%s%%' ORDER BY %s ASC" % (letter, sort_by))
        err = "Unknown column 'x' in 'order clause'" if MODE == "alwayserror" else query_error(sort_by)
        if err:
            self._send(200, HEAD + "<P><B>Invalid SQL query: %s</B><BR>%s</P>\n"
                       % (html.escape(query), html.escape(err)) + FOOT)
            return
        self._send(200, HEAD + ROWS + FOOT)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
