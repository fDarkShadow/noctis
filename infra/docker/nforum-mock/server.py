#!/usr/bin/env python3
"""Mock for CVE-2009-0882 — nForum showtheme.php id SQL injection.

showtheme.php always answers 200 (html_head + header image, then show_theme()).
show_theme($_GET['id']) runs
    SELECT * FROM themes WHERE id='<id>'
(7 columns: topic_id, id, title, subtitle, text, creator, date), prints "damn" and
exits unless exactly one row comes back, else prints
    <tr class="THEMETITLE"><td>TITLE<br>\n<small>SUBTITLE</small></td></tr> ... <td valign=top>TEXT</td>
Vuln (magic_quotes_gpc off): id is pasted raw. A tiny evaluator emulates
MySQL/MariaDB for the UNION SELECT row (0x hex literals, integers, a*b, CONCAT());
the injection must end with "-- " or "#" (else the trailing quote is a syntax
error). "FROM users" yields one row per account (two here), so the public PoC's
credential dump ends in "damn" — as on a real forum with several users.
Patched (magic_quotes_gpc on / escaped id): the quote stays inside the string,
MySQL casts it to its leading number — the UNION never runs.
Reflect (TN): the raw id is echoed back unevaluated.
NFORUM_DIR (e.g. /nforum) serves the application under a sub-directory.
"""
import html
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NFORUM_MODE", "patched")
BASE = os.environ.get("NFORUM_DIR", "").rstrip("/")
NCOLS = 7
THEMES = {1: ["1", "1", "Welcome", "First theme", "Hello from nForum!", "-1", "2004-04-20 12:00:00"]}
USERS = [("admin", "21232f297a57a5a743894a0e4a801fc3"), ("novel", "5f4dcc3b5aa765d61d8327deb882cf99")]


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


def ev(e, user=None):
    e = e.strip()
    m = re.fullmatch(r"(?i)concat\((.*)\)", e, re.S)
    if m:
        return "".join(ev(x, user) for x in split_top(m.group(1)))
    m = re.fullmatch(r"0x([0-9a-fA-F]+)", e)
    if m and len(m.group(1)) % 2 == 0:
        return bytes.fromhex(m.group(1)).decode("latin1")
    m = re.fullmatch(r"(-?\d+)\s*\*\s*(-?\d+)", e)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    if re.fullmatch(r"-?\d+", e) or e.upper() == "NULL":
        return "" if e.upper() == "NULL" else e
    if user and e in ("name", "passwd_hash"):
        return user[0] if e == "name" else user[1]
    raise SqlError(e)


def leading_int(s):
    m = re.match(r"\s*(-?\d+)", s)
    return int(m.group(1)) if m else 0


def run_query(raw_id):
    """Rows of SELECT * FROM themes WHERE id='<raw_id>'."""
    if "'" not in raw_id:
        row = THEMES.get(leading_int(raw_id))
        return [row] if row else []
    m = re.fullmatch(r"([^']*)'\s*union\s+(?:all\s+)?select\s+(.*?)(?:\s+from\s+(\w+))?\s*(?:--\s.*|#.*)",
                     raw_id, re.I | re.S)
    if not m:
        raise SqlError(raw_id.split("'", 1)[1][:40])
    rows = []
    first = THEMES.get(leading_int(m.group(1)))
    if first:
        rows.append(first)
    cols = split_top(m.group(2))
    if len(cols) != NCOLS:
        raise SqlError("The used SELECT statements have a different number of columns")
    table = (m.group(3) or "").lower()
    if table == "users":
        rows += [[ev(c, u) for c in cols] for u in USERS]
    elif table:
        raise SqlError("Table '%s' doesn't exist" % table)
    else:
        rows.append([ev(c) for c in cols])
    return rows


def head():
    return ('<!DOCTYPE html PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">\n<html>\n<head>\n'
            '<meta http-equiv="Content-Type" content="text/html; charset=koi8-r">\n'
            '<link rel="STYLESHEET" href="css/nforum.css">\n<title>nForum</title>\n</head>\n'
            '<body>\n<center><img src="img/crazy_dance.gif" alt="nForum"></center><br>\n')


def theme_page(raw_id, row, tail=""):
    out = ('<table class="THEME" align=center bgcolor="#25324e"><tr><td>\n'
           '\t\t<a class="NAVIGATION" href="answer.php?theme_id=' + raw_id + '">\n'
           '\t\t<img border=0 src="img/novelization/answer.jpg" alt="answer"></a></td></tr></table><br>\n')
    if row is None:
        return out + "damn"
    out += '<table class="THEME" align=center><tr class="THEMETITLE"><td>' + row[2] + "<br>\n"
    if row[3]:
        out += "<small>" + row[3] + "</small>"
    out += "</td></tr>\n"
    out += ('<table align=center width="95%" border=1><tr><td class="THEMEAUTHOR">'
            '<em class="GUEST">Guest</em><br><br><br>\n</td><td valign=top>' + row[4] + "</td></tr></table>")
    return out + (tail or '\n<p class="NAVBAR"><a href="index.php">nForum</a></p>\n</body>\n</html>\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path != BASE + "/showtheme.php":
            return self._send(404, "Not found")
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        raw_id = q.get("id", [""])[0]
        if MODE == "reflect":
            return self._send(200, head() + '<a href="answer.php?theme_id=">answer</a><p>No theme '
                              + html.escape(raw_id) + "</p></body></html>")
        if MODE != "vuln":
            # magic_quotes_gpc on: id='-1\' UNION ...' is a string MySQL casts to -1
            row = THEMES.get(leading_int(raw_id))
            return self._send(200, head() + theme_page(raw_id.replace("'", "\\'"), row))
        try:
            rows = run_query(raw_id)
        except SqlError as e:
            # mysql_err(): file/line/function + MySQL error, then exit
            return self._send(200, head() + "File: /var/www/nforum/themes.inc.php:63<br>Function: show_theme()<br>\n"
                              "MySQL error #1064: You have an error in your SQL syntax near '"
                              + str(e)[:40] + "'\n")
        # show_answers() then reuses the id unquoted: an injected id is a syntax error there
        tail = ("File: /var/www/nforum/answers.inc.php:14<br>Function: show_answers()<br>\n"
                "MySQL error #1064: You have an error in your SQL syntax\n") if "'" in raw_id else ""
        return self._send(200, head() + theme_page(raw_id, rows[0] if len(rows) == 1 else None, tail))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
