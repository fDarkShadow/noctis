#!/usr/bin/env python3
"""PHP-Quick-Arcade mock — phpqa_user_c cookie SQL injection (CVE-2010-1661).

Modelled on the PHP-Quick-Arcade 3.0.23 code (PLArcade fork): index.php requires
Arcade.php, whose preliminary code runs
    SELECT * FROM phpqa_accounts WHERE name='<phpqa_user_c>'
through run_query(), which strips "--", "UNION", "concat" and "pass" from the query and
echoes any MySQL error as  <script>alert('Database Error: <htmlspecialchars(error)>')…

PHPQA_MODE:
  vuln        3.0.21: cookie used as-is; footer "PHP-Quick-Arcade</a> 3.0.21"
  patched     3.0.23: cookie through htmlspecialchars(ENT_QUOTES) — no error
  magicquotes 3.0.21 under magic_quotes_gpc: quote backslash-escaped — no error,
              only the version footer of a cookie-less page is left (QoD 70 branch)
A cookie that names no account ends the page with the logged-out line, before the
footer, as Preliminary.php does.
  reflect     3.0.23, but the page also echoes the raw cookie and a canned
              "XPATH syntax error" line — must stay clean (no computed value)
PHPQA_DIR: install dir ("" = web root, e.g. "/phpqa").
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("PHPQA_MODE", "patched")
BASE = os.environ.get("PHPQA_DIR", "").rstrip("/")
ACCOUNT = "admin"  # the one account in the mock database
VERSION = "3.0.21" if MODE in ("vuln", "magicquotes") else "3.0.23"

EXTRACT = re.compile(
    r"^EXTRACTVALUE\(1,LPAD\((\d+)\*(\d+),(\d+),0x7e\)\)$", re.I)


def run_query_filter(sql):
    sql = sql.replace("--", "")
    for w in ("UNION", "concat", "pass"):
        sql = re.sub(w, "", sql, flags=re.I)
    return sql


def mysql_eval(cookie):
    """Return the MySQL error the accounts lookup raises, or None."""
    sql = run_query_filter("SELECT * FROM phpqa_accounts WHERE name='%s'" % cookie)
    # The user's text, without the query's own closing quote.
    inner = sql[len("SELECT * FROM phpqa_accounts WHERE name='"):-1]
    # Walk the literal the way MySQL does: '' and \' stay inside the string.
    i, n = 0, len(inner)
    while i < n:
        if inner[i] == "\\":
            i += 2
            continue
        if inner[i] == "'":
            if i + 1 < n and inner[i + 1] == "'":
                i += 2
                continue
            break
        i += 1
    if i >= n:
        return None  # the literal is never closed early: plain string, no error
    rest = inner[i:] + "'"  # from the quote that closes name='...
    m = re.fullmatch(r"'-(.*)-''", rest, re.S)
    if m:
        e = EXTRACT.fullmatch(m.group(1))
        if e:
            a, b, ln = int(e.group(1)), int(e.group(2)), int(e.group(3))
            val = str(a * b).rjust(ln, "~")[:ln] if ln >= len(str(a * b)) else str(a * b)[:ln]
            if "~" in val:
                return "XPATH syntax error: '%s'" % val[val.index("~"):][:32]
            return None
    near = rest[1:][:80]
    return ("You have an error in your SQL syntax; check the manual that corresponds "
            "to your MySQL server version for the right syntax to use near '%s' at line 1" % near)


def page(cookie):
    out = []
    if cookie is not None:
        if MODE == "vuln":
            user = cookie
        elif MODE == "magicquotes":
            user = cookie.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
        else:
            user = html.escape(cookie, quote=True).replace("&#x27;", "&#039;")
        err = mysql_eval(user)
        if err:
            h = html.escape(err, quote=True).replace("&#x27;", "&#039;")
            q = html.escape(run_query_filter(
                "SELECT * FROM phpqa_accounts WHERE name='%s'" % user), quote=True)
            out.append("<script language='Javascript'>\nalert('Database Error: %s');\n"
                       "alert('Query used: %s');\n</script>" % (h, q))
        if MODE == "reflect":
            out.append("<!-- debug: cookie %s ; last error: XPATH syntax error: '~123' -->"
                       % cookie)
        if user != ACCOUNT:
            # Preliminary.php: no account row for the cookie -> die() before the
            # page body and the footer (the real arcade's username/password mismatch).
            out.append("You are now logged out. This has occurred due to a username/password "
                       "mismatch. Please login again.")
            return "\n".join(out) + "\n"
        out.append("<div class='navigation'>Logged in: %s</div>" % html.escape(user))
    body = (
        "<html><head><title>Arcade</title></head><body>\n"
        "<div class='tableborder'><table width='100%'><tr><td class='headertableblock'>"
        "Arcade Games</td></tr></table></div>\n"
        + "\n".join(out) +
        "\n<div class='tableborder'><table width='100%' cellpadding='4' cellspacing='1'>"
        "<tr><td class='arcade1'>Powered by <a href='http://quickarcade.jcink.com'>"
        "PHP-Quick-Arcade</a> " + VERSION + " &copy; <a href='http://Jcink.com'>Jcink.com"
        "</a></td><td class='arcade1'>Queries Used: 7</td></tr></table></div>\n"
        "</body></html>\n")
    return body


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

    def _cookie(self):
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        for part in raw.split(";"):
            k, _, v = part.strip().partition("=")
            if k == "phpqa_user_c":
                return unquote(v.replace("+", " "))  # PHP url-decodes cookie values
        return None

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in (BASE + "/index.php", BASE + "/Arcade.php", BASE + "/"):
            self._send(200, page(self._cookie()))
        else:
            self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
