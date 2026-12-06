#!/usr/bin/env python3
"""Sendcard mock — sendcard.php view `id` SQL injection (CVE-2005-2404).

Emulates sendcard.php?view=1&id=<id> of Sendcard 3.2.3, which runs
    SELECT * FROM sendcard where id='<id>'
with `id` taken raw from the query string (extract($HTTP_GET_VARS)). On a
failing query the PHPLib DB_Sql class (Halt_On_Error = "yes") prints
    </td></tr></table><b>Database error:</b> Invalid SQL: <query><br>
    <b>MySQL Error</b>: <errno> (<error>)<br>
    Session halted.
A query that matches no row shows the "can't find your card" message.
Query outcome follows MySQL 4.1+ / MariaDB (checked on MariaDB 10.11):
  - `N' AND 1=IF(a+b=s,1,(SELECT 1 UNION SELECT 2)) AND '1'='1` fails with
    1242 "Subquery returns more than 1 row" whenever a+b != s, rows or not;
  - an id without a quote is valid; any other quote is a 1064 syntax error.

SENDCARD_MODE:
  vuln              Sendcard 3.2.3.
  vuln_debug        same, with the DB class Debug flag on: every query is
                    printed ("Debug: query = ...") before it runs, control
                    request included.
  vuln_mysql40      same code on MySQL 4.0 (no subqueries): every IF/UNION
                    request is a syntax error, so the boolean proof cannot
                    conclude — the quote + control branch (QoD 75) fires.
  magicquotes       3.2.3 with magic_quotes_gpc on: ' is sent as \\' so the
                    string literal is never closed — not exploitable, clean.
  patched           Sendcard 3.3.0: id quoted with quoteSmart() — clean.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("SENDCARD_MODE", "patched")
PAGES = {"/sendcard.php", "/sendcard/sendcard.php"}

BOOL_RE = re.compile(
    r"^([^']*)' AND 1=IF\((\d+)\+(\d+)=(\d+),1,\(SELECT 1 UNION SELECT 2\)\) AND '1'='1$", re.I)

HEAD = ("<html><head><title>sendcard - send an ecard</title></head>\n"
        "<body bgcolor=\"#FFFFFF\"><table width=\"600\" align=\"center\"><tr><td>\n")
FOOT = ("</td></tr></table>\n<p align=\"center\"><a href=\"http://www.sendcard.org/\">"
        "<img src=\"poweredbysendcard102x47.gif\" border=\"0\" alt=\"Powered by sendcard\"></a>"
        "</p></body></html>\n")
NO_CARD = ("Sorry, we can't seem to find your card.<br>Please check that you copied the "
           "full URL, and that the time limit hasn't expired.")


def mysql_error(id_):
    """(errno, error) for SELECT ... where id='<id>', None when valid."""
    if "'" not in id_.replace("\\'", ""):
        return None
    m = BOOL_RE.match(id_)
    if m and "'" not in m.group(1):
        if MODE == "vuln_mysql40":
            return (1064, "You have an error in your SQL syntax.  Check the manual that "
                          "corresponds to your MySQL server version for the right syntax to use "
                          "near '(SELECT 1 UNION SELECT 2)) AND '1'='1'' at line 1")
        if int(m.group(2)) + int(m.group(3)) != int(m.group(4)):
            return (1242, "Subquery returns more than 1 row")
        return None
    return (1064, "You have an error in your SQL syntax; check the manual that corresponds "
                  "to your MySQL server version for the right syntax to use near ''' at line 1")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Set-Cookie", "sc_language=en")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path not in PAGES:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        qs = parse_qs(url.query, keep_blank_values=True)
        view = qs.get("view", [""])[0]
        id_ = qs.get("id", [""])[0]
        if not view or view == "0":
            self._send(200, HEAD + "<form method=\"post\" action=\"sendcard.php\">"
                       "Choose a card</form>\n" + FOOT)
            return
        if MODE == "patched":
            # quoteSmart(): mysql_real_escape_string + quotes — always valid SQL
            self._send(200, HEAD + NO_CARD + FOOT)
            return
        if MODE == "magicquotes":
            id_ = re.sub(r"([\\'\"])", r"\\\1", id_)
        query = "SELECT * FROM sendcard where id='%s'" % id_
        out = [HEAD]
        if MODE == "vuln_debug":
            out.append("Debug: query = %s<br>\n" % query)
        err = mysql_error(id_)
        if err is None:
            out.append(NO_CARD + FOOT)
        else:
            out.append("</td></tr></table><b>Database error:</b> Invalid SQL: %s<br>\n" % query)
            out.append("<b>MySQL Error</b>: %d (%s)<br>\nSession halted." % err)
        self._send(200, "".join(out))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
