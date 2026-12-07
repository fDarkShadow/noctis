#!/usr/bin/env python3
"""Mock for CVE-2011-0512 — PHP-Fusion Teams Structure team.php team_id SQL injection.

Vuln: TEAMS_PATH?team_id=<id> runs
    SELECT * FROM fusion_teams WHERE team_id='<id>'
(17 columns, id inside single quotes, no escaping) and prints columns 3 and 5.
A tiny expression evaluator emulates MySQL for UNION SELECT rows (quoted
literals, integers, a*b); "--" / "#" end the query; a column-count mismatch
gives the MySQL error text.
Patched: team_id is cast to int — the UNION is cut off and -1 matches no row.
Reflect (TN): the raw team_id is echoed back unevaluated.
All modes: PHP-Fusion 6.x maincore.php GET filter — "(...)" or a double quote
ends the request with an empty page. Every page carries the PHP-Fusion footer.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TEAMS_MODE", "patched")
VULN_MODE = MODE == "vuln"
TEAMS_PATH = os.environ.get("TEAMS_PATH", "/files/infusions/teams_structure/team.php")
NCOLS = 17
TEAMS = {1: ["1", "2", "Red Team", "4", "Founded 2009", "6"] + [str(i) for i in range(7, 18)]}
FOOTER = ('<div class="footer">Powered by <a href="http://www.php-fusion.co.uk">PHP-Fusion</a> '
          'copyright &copy; 2002 - 2010 by Nick Jones.</div>')


class SqlError(Exception):
    pass


def ev(e):
    e = e.strip()
    m = re.fullmatch(r"'([^']*)'", e)
    if m:
        return m.group(1)
    m = re.fullmatch(r"(-?\d+)\s*\*\s*(-?\d+)", e)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    if re.fullmatch(r"-?\d+", e):
        return e
    raise SqlError(e)


def run_query(raw_id):
    """WHERE team_id='<raw_id>' — the app appends the closing quote."""
    if "'" not in raw_id:
        return TEAMS.get(intval(raw_id))
    raw_id += "'"  # the app's own closing quote follows the injected value
    m = re.fullmatch(r"\s*(-?\d*)'\s*union\s+(?:all\s+)?select\s+(.*?)(?:--(?:\s.*)?|#.*)?", raw_id, re.I | re.S)
    if not m:
        raise SqlError(raw_id)
    first = TEAMS.get(intval(m.group(1)))
    if first:
        return first
    cols = re.findall(r"'[^']*'|[^,\s][^,]*", m.group(2))
    if len(cols) != NCOLS:
        raise SqlError("The used SELECT statements have a different number of columns")
    return [ev(c) for c in cols]


def intval(s):
    m = re.match(r"\s*(-?\d+)", s)
    return int(m.group(1)) if m else 0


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

    def _page(self, inner):
        return ("<html><head><title>PHP-Fusion Powered Website</title></head><body>"
                + inner + FOOTER + "</body></html>")

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path in ("/", "/index.php"):
            return self._send(200, self._page('<a href="' + TEAMS_PATH + '?team_id=1">Teams</a>'))
        if url.path != TEAMS_PATH:
            return self._send(404, self._page("<p>Page not found.</p>"))
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        for vals in q.values():
            for v in vals:
                if re.search(r'\([^>]*"?[^)]*\)', v) or '"' in v:
                    return self._send(200, "")
        raw_id = q.get("team_id", ["0"])[0]
        if MODE == "reflect":
            return self._send(200, self._page("<p>No team with id " + raw_id + ".</p>"))
        try:
            row = run_query(raw_id) if VULN_MODE else TEAMS.get(intval(raw_id))
        except SqlError:
            return self._send(200, self._page(
                "You have an error in your SQL syntax; check the manual that corresponds "
                "to your MySQL server version for the right syntax to use"))
        if not row:
            return self._send(200, self._page("<p>Team not found.</p>"))
        return self._send(200, self._page(
            "<h2>" + row[2] + "</h2><p>" + row[4] + "</p>"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
