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

WowBB <= 1.61 flaws (CVE-2004-2180 XSS / CVE-2004-2181 SQLi), off by default so
the view_user.php sort_by behaviour above is unchanged:
  WOWBB_VERSION  version in every footer (default 1.62).
  WOWBB_XSS      raw     — search.php q, index.php / view_forum.php show and
                           view_user.php letter / country echoed unencoded;
                 escaped — echoed HTML-encoded (default);
                 echo    — raw echo of the query string on ANY path, even
                           404s (generic reflector) — must stay clean.
  WOWBB_SQLI     on      — view_topic.php forum_id (numeric WHERE) and
                           view_user.php page (LIMIT offset) unfiltered, MySQL
                           4.1+ (IF/UNION two-row subquery fails on a wrong sum);
                 mysql40 — same sinks without subqueries (any SELECT inside is
                           a syntax error) — quote branch only;
                 anyerror— view_topic.php prints the SQL error on every
                           forum_id (control included), view_user.php page
                           errors on any value but the default — must stay clean;
                 page    — only view_user.php page unfiltered (forum_id cast
                           to int) — page quote branch;
                 off     — forum_id / page cast to int (default).
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("WOWBB_MODE", "patched")
VERSION = os.environ.get("WOWBB_VERSION", "1.62")
XSS = os.environ.get("WOWBB_XSS", "escaped")
SQLI = os.environ.get("WOWBB_SQLI", "off")
DIRS = ("", "/wowbb", "/forum", "/forums", "/board")
PAGES = {"/view_user.php", "/wowbb/view_user.php", "/forum/view_user.php"}
COLUMNS = {"user_name", "user_joined", "user_posts", "user_id"}

BOOL_RE = re.compile(r"^IF\((\d+)\+(\d+)=(\d+),1,\(SELECT 1 UNION SELECT 2\)\)$", re.I)

HEAD = ("<HTML><HEAD><TITLE>WowBB Forums</TITLE>"
        "<LINK REL=\"stylesheet\" HREF=\"templates/default/style.css\"></HEAD><BODY>\n"
        "<TABLE WIDTH=\"100%\"><TR><TD CLASS=\"title\">Members</TD></TR></TABLE>\n")
FOOT = ("<P ALIGN=\"center\" CLASS=\"small\">Powered by <A HREF=\"http://www.wowbb.com/\" "
        "TITLE=\"WowBB Forum Software - Bulletin Board\">WowBB %s</A></P></BODY></HTML>\n" % VERSION)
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

    def _echo(self, value):
        return value if XSS == "raw" else html.escape(value)

    def _sql_page(self, query, err):
        self._send(200, HEAD + "<P><B>Invalid SQL query: %s</B><BR>%s</P>\n"
                   % (html.escape(query), html.escape(err)) + FOOT)

    def _numeric_where(self, value):
        """MySQL outcome of `... WHERE forum_id = <value>`: error text or None."""
        if SQLI == "anyerror":
            return "Unknown column 'forum_id' in 'where clause'"
        if re.fullmatch(r"\d+", value):
            return None
        m = BOOL_RE.match(value)
        if m and SQLI == "on":
            if int(m.group(1)) + int(m.group(2)) != int(m.group(3)):
                return "Subquery returns more than 1 row"
            return None
        return ("You have an error in your SQL syntax; check the manual that corresponds "
                "to your MySQL server version for the right syntax to use near '%s' at line 1"
                % value[:40])

    def _wowbb_2004(self, url, qs):
        """CVE-2004-2180/2181 pages; True when the request was answered."""
        page = None
        for d in DIRS:
            if url.path.startswith(d + "/") and url.path[len(d):].count("/") == 1:
                page = url.path[len(d):]
                break
        if page in ("/index.php", "/view_forum.php"):
            show = qs.get("show", [""])[0]
            body = "<P>Forums</P>"
            if show:
                body += "<P>Showing: <B>%s</B></P>" % self._echo(show)
            self._send(200, HEAD + body + "\n" + FOOT)
            return True
        if page == "/search.php":
            q = qs.get("q", [""])[0]
            body = "<FORM ACTION=\"search.php\"><INPUT NAME=\"q\" VALUE=\"\"></FORM>"
            if q:
                body += "<P>No posts found matching <B>%s</B></P>" % self._echo(q)
            self._send(200, HEAD + body + "\n" + FOOT)
            return True
        if page == "/view_topic.php":
            forum_id = qs.get("forum_id", ["1"])[0]
            topic_id = qs.get("topic_id", ["1"])[0]
            if SQLI not in ("off", "page"):
                query = ("SELECT forum_name, forum_status FROM wowbb_forums WHERE forum_id = %s"
                         % forum_id)
                err = self._numeric_where(forum_id)
                if err:
                    self._sql_page(query, err)
                    return True
            elif not re.fullmatch(r"\d+", forum_id):
                forum_id = "0"
            self._send(200, HEAD + "<P>Topic %s in forum %s</P>\n"
                       % (html.escape(topic_id[:10]), html.escape(forum_id[:10])) + FOOT)
            return True
        return False

    def do_GET(self):
        url = urlsplit(self.path)
        qs = parse_qs(url.query, keep_blank_values=True)
        if XSS == "echo":
            self._send(200 if url.path.endswith(".php") else 404,
                       HEAD + "<P>%s</P>\n" % url.query + FOOT)
            return
        if url.path not in PAGES and self._wowbb_2004(url, qs):
            return
        if url.path not in PAGES:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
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
        extra = ""
        if XSS != "escaped" and (letter or qs.get("country")):
            extra = "<P>Members: <B>%s</B> %s</P>\n" % (
                self._echo(letter), self._echo(qs.get("country", [""])[0]))
        pg = qs.get("page", [""])[0]
        if SQLI != "off" and pg:
            lim = "SELECT user_id, user_name FROM wowbb_users LIMIT %s, 25" % pg
            if SQLI == "anyerror" or not re.fullmatch(r"\d+", pg):
                self._sql_page(lim, "You have an error in your SQL syntax; check the manual "
                               "that corresponds to your MySQL server version for the right "
                               "syntax to use near '%s, 25' at line 1" % pg[:40])
                return
        self._send(200, HEAD + extra + ROWS + FOOT)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
