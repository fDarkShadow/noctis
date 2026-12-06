#!/usr/bin/env python3
"""Mock for phpDatingClub 3.7 — search.php sform[day] SQL injection
(CVE-2009-2179) and website.php page reflected XSS (CVE-2009-2178).

The product source is not publicly reachable any more; the request shapes
follow the public advisory (EDB-8990): a 44-column UNION SELECT through
search.php?mode=day&sform[day]=-1 union select 1,version(),3,...,44-- (column
2 printed in the results list), and website.php?page=<script>alert(0)</script>.
index.php always carries the "Powered by <a ...>phpDatingClub</a>" footer.

Modes (DATINGCLUB_MODE):
  vuln     sform[day] goes unquoted into
               SELECT <44 columns> FROM users WHERE ... birth_day=<day> ...
           A tiny evaluator emulates MySQL for UNION SELECT rows (0x hex
           literals, integers, a*b, CONCAT()); "--" (the query goes on with
           " ORDER BY ... LIMIT", so a trailing "--" is followed by a space) or
           "#" comment the rest of the query out; a column-count mismatch or an
           unknown expression gives a mysql error page. Columns 2 (login) and
           5 (city) of every row are listed. website.php includes
           "pages/<page>.php" and the failing include() warning prints the raw
           page value (html_errors on).
  patched  day is cast to int (the UNION is cut off, -1 matches no row) and
           website.php only accepts known page names, echoing an unknown one
           through htmlspecialchars().
  reflect  TN: search.php echoes the raw sform[day] value without running it;
           website.php prints page raw inside a single-quoted attribute
           (only ' escaped) — not executable as an element.
DATINGCLUB_DIR (e.g. /phpDatingClub) serves the application under a sub-directory.
"""
import html
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DATINGCLUB_MODE", "patched")
BASE = os.environ.get("DATINGCLUB_DIR", "").rstrip("/")
NCOLS = 44
PAGES = {"about": "<p>About our club.</p>", "terms": "<p>Terms of use.</p>"}
FOOTER = ('<div class="copy">Powered by <a href="http://www.w2b.ru/" '
          'target="_blank">phpDatingClub</a> &copy; 2008</div>')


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
    if re.fullmatch(r"(?i)version\(\)", e):
        return "5.0.51a-24"
    raise SqlError(e)


def run_query(raw_day):
    """birth_day=<raw_day> ORDER BY last_login DESC LIMIT 0,20"""
    m = re.fullmatch(r"\s*(-?\d+)\s*", raw_day)
    if m:
        return []
    m = re.fullmatch(r"\s*(-?\d+)\s+union\s+(?:all\s+)?select\s+(.*?)\s*(--(?:\s.*)?|#.*)",
                     raw_day, re.I | re.S)
    if not m:
        raise SqlError(raw_day)
    cols = split_top(m.group(2))
    if len(cols) != NCOLS:
        raise SqlError("The used SELECT statements have a different number of columns")
    return [[ev(c) for c in cols]]


def page(title, body):
    return ("<html><head><title>" + title + " - phpDatingClub</title></head><body>\n"
            + body + "\n" + FOOTER + "\n</body></html>")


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

    def search(self, q):
        if q.get("mode", [""])[0] != "day":
            return self._send(200, page("Search", "<form action=\"search.php\">Search</form>"))
        raw = q.get("sform[day]", [""])[0]
        if MODE == "reflect":
            return self._send(200, page("Search", "<p>No members born on day "
                                        + raw + "</p>"))
        try:
            if MODE == "vuln":
                rows = run_query(raw)
            else:
                rows = []  # day cast to int: -1 (or any value) matches no member here
        except SqlError as e:
            return self._send(200, page("Search", "Query failed: You have an error in "
                                        "your SQL syntax near '" + str(e)[:40] + "'"))
        items = "".join('<tr><td class="login">' + r[1] + "</td><td>" + r[4] + "</td></tr>\n"
                        for r in rows)
        return self._send(200, page("Search", "<table class=\"results\">\n" + items
                                    + "</table>\n<p>Found: " + str(len(rows)) + "</p>"))

    def website(self, q):
        p = q.get("page", ["about"])[0]
        if MODE == "reflect":
            return self._send(200, page("Info", "<input type='hidden' name='page' value='"
                                        + p.replace("'", "&#039;") + "'>"))
        if p in PAGES:
            return self._send(200, page("Info", PAGES[p]))
        if MODE == "vuln":
            return self._send(200, page("Info", "<br />\n<b>Warning</b>:  include(pages/" + p
                                        + ".php) [<a href='function.include'>function.include"
                                        "</a>]: failed to open stream: No such file or "
                                        "directory in <b>/var/www/website.php</b> on line 12"
                                        "<br />"))
        return self._send(200, page("Info", "<p>Unknown page " + html.escape(p) + "</p>"))

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        if url.path in (BASE + "/", BASE + "/index.php"):
            return self._send(200, page("Home", "<h1>Welcome to our dating club</h1>"))
        if url.path == BASE + "/search.php":
            return self.search(q)
        if url.path == BASE + "/website.php":
            return self.website(q)
        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
