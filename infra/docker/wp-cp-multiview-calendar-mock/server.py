#!/usr/bin/env python3
"""WordPress CP Multi View Event Calendar mock — CVE-2014-8586.

Emulates the plugin's front-end data feed
    /?cpmvc_id=1&cpmvc_do_action=mvparse&f=datafeed&method=list&calid=<calid>
whose `calid` (plugin <= 1.0.1) is concatenated unquoted into
    SELECT * FROM wp_dc_mv_events WHERE calid=<calid> AND datetime_start BETWEEN ...
WordPress adds magic quotes to $_GET first (" -> \\"), and wpdb prints a failed
query as an HTML block with htmlspecialchars(ENT_QUOTES) before the JSON reply.
Behaviour reproduced from a reconstructed PHP sink on MariaDB 10.11.

MVCAL_MODE:
  vuln          errors shown; EXTRACTVALUE(1,CONCAT(0x7e,(SELECT a+b))) raises
                "XPATH syntax error: '~<a+b>'"; any other non-numeric calid is a
                syntax error quoting the text after the number.
  vuln_noxpath  errors shown, but a server without EXTRACTVALUE (MySQL 5.0):
                that call is "FUNCTION ... does not exist" — the feed's
                syntax-error branch (QoD 75) must carry the detection.
  vuln_blind    database errors hidden (WordPress default); only the derived
                table SLEEP(n) is observable (sleeps once, even with no rows).
  vuln_blind_x2 as vuln_blind, but the injected query runs twice (2n seconds),
                as when a plugin reuses calid in a second query.
  tarpit        not the plugin: a WAF that delays every request carrying SLEEP
                by the same 8 s and hides everything — must stay clean.
  patched       1.0.2: calid passed through intval().
"""
import os
import re
import time
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("MVCAL_MODE", "patched")
WP_PATHS = {"/", "/wordpress/", "/blog/"}

XV_RE = re.compile(r"^extractvalue\(1,concat\(0x7e,\(SELECT (\d+)\+(\d+)\)\)\)$", re.I)
SLEEP_RE = re.compile(r"\(\s*SELECT\s+1\s+FROM\s+\(\s*SELECT\s*\(\s*SLEEP\s*\(\s*(\d+)\s*\)\s*\)\s*\)\s*\w+\s*\)", re.I)
NUM_RE = re.compile(r"^\s*(\d+)(.*)$", re.S)
JSON_OK = ('{"events":[],"issort":true,"start":"10\\/1\\/2014 00:00",'
           '"end":"11\\/1\\/2014 00:00","error":null}')
TAIL = " AND datetime_start BETWEEN '2014-10-01' AND '2014-11-01' ORDER BY datetime_start"


def wpdb_error(msg, sql):
    return ("<div id='error'><p class='wpdberror'><strong>WordPress database error:</strong> "
            f"[{escape(msg, quote=True).replace('&#x27;', '&#039;')}]<br />\n"
            f"<code>{escape(sql, quote=True).replace('&#x27;', '&#039;')}</code></p></div>")


def run_query(calid):
    """Return (error message or None) for the vulnerable query."""
    m = XV_RE.match(calid)
    if m:
        if MODE == "vuln_noxpath":
            return "FUNCTION wp.extractvalue does not exist"
        return f"XPATH syntax error: '~{int(m.group(1)) + int(m.group(2))}'"
    s = SLEEP_RE.search(calid)
    if s:
        factor = 2 if MODE == "vuln_blind_x2" else 1
        time.sleep(min(int(s.group(1)), 15) * factor)
        return None
    n = NUM_RE.match(calid)
    if n and n.group(2).strip() == "":
        return None
    rest = (n.group(2) if n else calid).lstrip() + TAIL
    return ("You have an error in your SQL syntax; check the manual that corresponds to your "
            f"MySQL server version for the right syntax to use near '{rest[:80]}' at line 1")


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
        if url.path not in WP_PATHS:
            self._send(404, "<html><body>Not Found</body></html>")
            return
        calid = qs.get("calid", [""])[0]
        if MODE == "tarpit":
            if "SLEEP" in calid.upper():
                time.sleep(8)
            self._send(200, "<html><body>Welcome</body></html>")
            return
        if (qs.get("cpmvc_do_action", [""])[0] != "mvparse"
                or qs.get("f", [""])[0] != "datafeed"):
            self._send(200, "<html><body>Just another WordPress site</body></html>")
            return
        if MODE == "patched":
            self._send(200, JSON_OK)
            return
        calid = calid.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')  # magic quotes
        err = run_query(calid)
        out = JSON_OK
        if err and MODE not in ("vuln_blind", "vuln_blind_x2"):
            out = wpdb_error(err, f"SELECT * FROM wp_dc_mv_events WHERE calid={calid}{TAIL}") + out
        self._send(200, out)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
