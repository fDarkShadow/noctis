#!/usr/bin/env python3
"""WordPress Spider Event Calendar (Webdorado) mock — CVE-2015-2196.

Emulates admin-ajax.php?action=spiderbigcalendar_month, whose `cat_id`
parameter (plugin <= 1.4.9) is concatenated unquoted into
    ... WHERE event.category IN (<cat_id>) AND ... ORDER BY ...

vuln mode (SPIDERCAL_MODE=vuln) emulates what MySQL does with the injected SQL:
  * `0) UNION SELECT c1,...,cN#` — when N equals SPIDERCAL_COLUMNS (19 by
    default, the real 1.4.9 shape: 18 event columns + category color) the 5th
    column is rendered as an event title; CONCAT(0x<hex>,A*B) is evaluated
    (hex decoded, product computed). Any other N is an SQL error: the query
    returns no rows and the page renders an empty month, like the real plugin.
  * `(SELECT 1 FROM (SELECT(SLEEP(n)))x)` — sleeps n seconds once (derived
    table materialised once, even with zero matching rows).
SPIDERCAL_COLUMNS=20 (inventory container_env) makes the 19-column UNION
miss, so the time-based fallback branch of the feed is exercised.

patched mode: cat_id must match /^[0-9,]+$/ (fix in 1.4.12) — anything else
is ignored and the plain month view is rendered.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

VULN_MODE = os.environ.get("SPIDERCAL_MODE", "patched") == "vuln"
UNION_COLUMNS = int(os.environ.get("SPIDERCAL_COLUMNS", "19"))

AJAX_PATHS = {"/wp-admin/admin-ajax.php", "/wordpress/wp-admin/admin-ajax.php"}

UNION_RE = re.compile(r"^\s*0\)\s*UNION\s+SELECT\s+(.*?)\s*(#|--\s)", re.I | re.S)
CONCAT_RE = re.compile(r"^CONCAT\(0x([0-9a-fA-F]+),(\d+)\*(\d+)\)$", re.I)
HEX_RE = re.compile(r"^0x([0-9a-fA-F]+)$")
SLEEP_RE = re.compile(r"\(\s*SELECT\s+1\s+FROM\s+\(\s*SELECT\s*\(\s*SLEEP\s*\(\s*(\d+)\s*\)\s*\)\s*\)\s*\w+\s*\)", re.I)


def split_top_level(expr):
    """Split a SELECT list on commas that are not inside parentheses."""
    parts, depth, cur = [], 0, ""
    for ch in expr:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur.strip())
            cur = ""
        else:
            cur += ch
    parts.append(cur.strip())
    return parts


def eval_title(col):
    m = CONCAT_RE.match(col)
    if m:
        prefix = bytes.fromhex(m.group(1)).decode("latin-1")
        return prefix + str(int(m.group(2)) * int(m.group(3)))
    m = HEX_RE.match(col)
    if m:
        return bytes.fromhex(m.group(1)).decode("latin-1")
    return col


def page(events):
    """Minimal month view: day cells, and one event title on day 10."""
    cells = []
    for day in range(1, 29):
        if day == 10 and events:
            titles = "".join(f"<b>&nbsp;{t}</b><br>" for t in events)
            cells.append(f'<td class="cala_day"><div>{day}</div><div>{titles}</div></td>')
        else:
            cells.append(f'<td class="calday"><span>{day}</span></td>')
    nav = ("<a onclick=\"showbigcalendar('bigcalendar1', "
           "'/wp-admin/admin-ajax.php?action=spiderbigcalendar_month&amp;theme_id=13"
           "&amp;calendar=1&amp;date=2015-03')\">&raquo;</a>")
    return ('<div id="bigcalendar1"><table class="general_table">'
            f'<tr><td>February 2015 {nav}</td></tr><tr id="days">{"".join(cells)}</tr>'
            '</table></div>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        qs = parse_qs(url.query, keep_blank_values=True)
        if url.path not in AJAX_PATHS:
            self._send(404, "<html><body>Not Found</body></html>")
            return
        action = qs.get("action", [""])[0]
        if action != "spiderbigcalendar_month":
            self._send(400, "0", "text/plain")
            return

        cat_id = qs.get("cat_id", [""])[0]
        events = []
        if VULN_MODE:
            m = UNION_RE.match(cat_id)
            if m:
                cols = split_top_level(m.group(1))
                if len(cols) == UNION_COLUMNS:
                    events.append(eval_title(cols[4]))
            s = SLEEP_RE.search(cat_id)
            if s:
                time.sleep(min(int(s.group(1)), 15))
        # patched: cat_ids must match /^[0-9,]+$/, otherwise ignored
        self._send(200, page(events))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
