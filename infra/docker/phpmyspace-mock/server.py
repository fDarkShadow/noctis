#!/usr/bin/env python3
"""Mock for CVE-2010-0377 — PHPMySpace Gold arcade "gid" SQL injection.

Vuln (modules/arcade/index.php?act=play_game, PHPMySpace Gold 8.0 / 8.10, no
authentication). The product is commercial and its source is not reachable; the shape
follows the public advisory (EDB-33551): gid is pasted unquoted into a 5-column SELECT
and column 4 is printed —
    $gid = $_GET['gid'];
    $res = mysql_query("SELECT gid, gname, gfile, gtitle, gplays FROM arcade_games WHERE gid=$gid");
    $row = mysql_fetch_array($res);
    echo "<h2>" . $row[3] . "</h2>" . "<embed src=\"games/" . $row[2] . "\">";
A tiny evaluator emulates MySQL/MariaDB for a UNION [ALL] SELECT row (0x hex literals,
integers, a*b, CONCAT(), user()); "/**/", "-- " and "#" comments are honoured.
register.php carries the "Powered by phpMySpace Gold <ver>" footer and generator meta tag.

PHPMYSPACE_MODE:
  vuln      — the query above; register.php reports 8.0.
  patched   — gid is cast with intval() (no fixed release exists: this is a hardened
              install) and the version number is removed from register.php.
  noarcade  — (QoD 70 fallback) the arcade module is removed (404); register.php
              reports PHPMYSPACE_VERSION (default 8.10).
  reflect   — (TN) the raw gid value is printed in the page heading, unevaluated, and
              register.php reports 7.0 (not listed as affected).
PHPMYSPACE_DIR (e.g. /phpmyspace) serves the application under a sub-directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PHPMYSPACE_MODE", "patched")
BASE = os.environ.get("PHPMYSPACE_DIR", "").rstrip("/")
VERSION = os.environ.get("PHPMYSPACE_VERSION",
                         {"vuln": "8.0", "noarcade": "8.10", "reflect": "7.0"}.get(MODE, ""))
NCOLS = 5
# gid, gname, gfile, gtitle, gplays
GAMES = [
    ["1", "pacman", "pacman.swf", "Pac-Man", "120"],
    ["2", "tetris", "tetris.swf", "Tetris", "87"],
]


def gold(sep=" "):
    return "phpMySpace Gold" + (sep + VERSION if VERSION else "")


def top():
    return ("<html>\n<head>\n<title>My Community - Arcade</title>\n"
            "<meta name=\"generator\" content=\"" + gold() + "\">\n</head>\n<body>\n"
            "<div id=\"nav\"><a href=\"index.php\">Home</a> | <a href=\"register.php\">"
            "Register</a> | <a href=\"modules/arcade/index.php\">Arcade</a></div>\n")


def bottom():
    return "\n<div id=\"footer\">Powered by " + gold() + "</div>\n</body>\n</html>\n"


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
    if re.fullmatch(r"(?i)user\(\)", e):
        return "community@localhost"
    m = re.fullmatch(r"0x([0-9a-fA-F]+)", e)
    if m and len(m.group(1)) % 2 == 0:
        return bytes.fromhex(m.group(1)).decode("latin1")
    m = re.fullmatch(r"(-?\d+)\s*\*\s*(-?\d+)", e)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    if re.fullmatch(r"-?\d+", e):
        return e
    raise SqlError("syntax")


def run_query(gid):
    """Rows of "SELECT gid, gname, gfile, gtitle, gplays FROM arcade_games WHERE gid=$gid"."""
    s = re.sub(r"/\*.*?\*/", " ", gid, flags=re.S)
    s = re.split(r"#|--\s", s, maxsplit=1)[0]
    m = re.fullmatch(r"\s*(-?\d+)\s*(?:union\s+(?:all\s+)?select\s+(.*?))?\s*", s, re.I | re.S)
    if not m:
        raise SqlError("syntax")
    rows = [g for g in GAMES if g[0] == str(int(m.group(1)))]
    if m.group(2) is not None:
        cols = split_top(m.group(2))
        if len(cols) != NCOLS:
            raise SqlError("The used SELECT statements have a different number of columns")
        rows = rows + [[ev(c) for c in cols]]
    return rows


def php_intval(v):
    m = re.match(r"\s*([+-]?\d+)", v)
    return int(m.group(1)) if m else 0


FETCH_WARN = ("<br />\n<b>Warning</b>:  mysql_fetch_array(): supplied argument is not a "
              "valid MySQL result resource in <b>/var/www/modules/arcade/index.php</b> "
              "on line <b>41</b><br />\n")


def render_game(rows, warn="", heading=None):
    if not rows:
        return top() + warn + "<h2></h2><p>Game not found.</p>" + bottom()
    row = rows[0]
    title = row[3] if heading is None else heading
    return (top() + "<h2>" + (title or "") + "</h2>\n<embed src=\"games/" + (row[2] or "")
            + "\" width=\"550\" height=\"400\">\n<p>Played " + (row[4] or "0") + " times</p>"
            + bottom())


REGISTER = ("<h1>Join our community</h1>\n<form method=\"post\" action=\"register.php\">\n"
            "Username: <input type=\"text\" name=\"username\"><br>\n"
            "Password: <input type=\"password\" name=\"password\"><br>\n"
            "Email: <input type=\"text\" name=\"email\"><br>\n"
            "<input type=\"submit\" value=\"Register\">\n</form>\n")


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

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        if url.path in (BASE + "/", BASE + "/index.php"):
            return self._send(200, top() + "<h1>Welcome to My Community</h1>" + bottom())
        if url.path == BASE + "/register.php":
            return self._send(200, top() + REGISTER + bottom())
        if url.path != BASE + "/modules/arcade/index.php" or MODE == "noarcade":
            return self._send(404, "<h1>Not Found</h1>")
        if q.get("act", [""])[0] != "play_game":
            return self._send(200, render_game([GAMES[0]]))
        gid = q.get("gid", [""])[0]
        if MODE == "reflect":
            return self._send(200, render_game([GAMES[0]], heading="Game #" + gid))
        if MODE == "patched":
            n = str(php_intval(gid))
            return self._send(200, render_game([g for g in GAMES if g[0] == n]))
        try:
            rows = run_query(gid)
        except SqlError:
            return self._send(200, render_game([], FETCH_WARN))
        return self._send(200, render_game(rows))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
