#!/usr/bin/env python3
"""AWStats Totals mock — awstatstotals.php `sort` PHP code injection (CVE-2008-3922).

AWStats Totals 1.0 - 1.14 sorts its per-site table with
    usort($rows, create_function('$a,$b', '... $a["' . $sort . '"] ...'))
where $sort = $_GET['sort'], unfiltered: `"].<expr>.$a["` closes the
array key and <expr> runs when usort() first calls the comparator (only with
two or more rows). 1.15+ only accepts a known column name.

Modes (AWSTATS_TOTALS_MODE):
  vuln     evaluates the injected exit("NOCTIS".(a*b)) like PHP would
           (prints the string, ends the script); any other non-column value
           gives a PHP parse error.
  magicq   vulnerable, but magic_quotes_gpc is on: `"` arrives as `\"`, so
           only the quote-free `{${exit(strval(a*b))}}` form runs.
  single   vulnerable code but only one site in the table: usort() never calls
           the comparator, so nothing runs (normal page).
  reflect  echoes the raw sort value in the column links, never evaluates it
           (FP trap).
  patched  sort is checked against the column list (1.15+), normal page.

AWSTATS_TOTALS_DIR sets the install directory (default "/awstatstotals";
"" = web root). Only the expression the noctis feed sends is emulated;
nothing is passed to a real PHP interpreter.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("AWSTATS_TOTALS_MODE", "patched")
BASE = os.environ.get("AWSTATS_TOTALS_DIR", "/awstatstotals")

COLUMNS = ["config", "visits", "unique", "pages", "hits", "bandwidth"]

ROWS = [
    ("www.example.org", 1204, 811, 5230, 20411, "1.21 GB"),
    ("shop.example.org", 377, 254, 1802, 6013, "402.77 MB"),
]

INTERP = re.compile(r'^\{\$\{exit\(strval\((\d+)\*(\d+)\)\)\}\}$')

INJECT = re.compile(
    r'^"\]\.exit\("NOCTIS"\.\((\d+)\*(\d+)\)\)\.\$a\["$')


def page(sort_link_value, rows):
    links = "".join(
        '<th><a href="awstatstotals.php?month=12&amp;year=2008&amp;sort=%s">%s</a></th>'
        % (sort_link_value if MODE == "reflect" else c, c)
        for c in COLUMNS)
    body = "".join(
        "<tr><td>%s</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%s</td></tr>" % r
        for r in rows)
    return ("<!DOCTYPE html PUBLIC \"-//W3C//DTD HTML 4.01 Transitional//EN\">\n"
            "<html>\n<head>\n<title>AWStats Totals</title>\n</head>\n<body>\n"
            "<table>\n<tr>%s</tr>\n%s\n</table>\n"
            "<p>AWStats Totals v1.14</p>\n</body>\n</html>\n" % (links, body))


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
        if url.path != BASE + "/awstatstotals.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        qs = parse_qs(url.query, keep_blank_values=True)
        sort = qs.get("sort", ["bandwidth"])[0]

        if MODE in ("vuln", "magicq") and sort not in COLUMNS:
            if MODE == "magicq":
                sort = sort.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")
            m = INJECT.match(sort)
            mi = INTERP.match(sort)
            if mi:
                # "{${exit(strval(a*b))}}" interpolation: exit() prints the product.
                self._send(200, "%d" % (int(mi.group(1)) * int(mi.group(2))))
            elif m:
                # exit(<string>) prints the string and ends the script.
                self._send(200, "NOCTIS%d" % (int(m.group(1)) * int(m.group(2))))
            else:
                self._send(200, "<br />\n<b>Parse error</b>:  syntax error in "
                                "<b>/var/www/awstatstotals/awstatstotals.php(%d) : "
                                "runtime-created function</b> on line <b>1</b><br />\n" % 151)
            return

        rows = ROWS[:1] if MODE == "single" else ROWS
        link = html.escape(sort, quote=False) if MODE == "reflect" else sort
        self._send(200, page(link, rows))

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
