#!/usr/bin/env python3
"""XOOPS Glossaire module 1.0 mock — CVE-2014-3935.

Emulates /modules/glossaire/glossaire-aff.php?lettre=<lettre>, which puts
`lettre` unescaped into two quoted-string queries
    SELECT COUNT(*) FROM xoops_glossaire WHERE affiche='O' AND lettre='<lettre>' ORDER BY nom
    SELECT * FROM xoops_glossaire WHERE affiche='O' AND lettre='<lettre>' ORDER BY nom LIMIT 0,10
and hands each result to fetch_row(): a failed query prints the PHP warning
"mysql_fetch_row() expects parameter 1 to be resource, boolean given".
Behaviour reproduced from a reconstructed PHP sink on MariaDB 10.11:
  - RLIKE IF(a+b=s,1,0x28) fails ("(" regex) whenever a+b != s, even on an empty table;
  - the derived-table SLEEP(n) sleeps once per query, i.e. 2n per page.

GLOSSAIRE_MODE:
  vuln          errors displayed (PHP 5 warning).
  vuln_php8     errors displayed, PHP 8: the first failed fetch is a fatal
                TypeError naming mysqli_fetch_row() (page stops there).
  vuln_norlike  errors displayed, but a filter rejects any request containing
                RLIKE with the same error page — the boolean proof cannot run,
                the quote + control branch (QoD 75) must carry the detection.
  vuln_logger   XOOPS database class silences the PHP warning (@), but the
                XOOPS debug logger prints each failed query's MySQL error.
  vuln_blind    errors hidden (display_errors=0); only SLEEP is observable.
  tarpit        not the module: a WAF delaying every SLEEP request by the same
                8 s, errors hidden — must stay clean.
  patched       `lettre` reduced to one alphanumeric character.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("GLOSSAIRE_MODE", "patched")
PAGES = {"/modules/glossaire/glossaire-aff.php", "/xoops/modules/glossaire/glossaire-aff.php"}
ROWS = {"K": ["Kernel", "Kilo"], "A": ["Apple"]}

RLIKE_RE = re.compile(r"^(\w*)' AND 1 RLIKE IF\((\d+)\+(\d+)=(\d+),1,0x28\) AND 'x'='x$", re.I)
SLEEP_RE = re.compile(r"^(\w*)' AND \(SELECT 1 FROM \(SELECT\(SLEEP\((\d+)\)\)\)\w+\) AND 'x'='x$", re.I)

HEAD = ("<html><head><title>XOOPS Site - Glossaire</title>"
        "<script type='text/javascript' src='/include/xoops.js'></script></head><body>\n"
        "<script type='text/javascript'>xoopsGetElementById('xo-page');</script>\n")
WARN = ("<br />\n<b>Warning</b>:  mysql_fetch_{fn}() expects parameter 1 to be resource, boolean "
        "given in <b>/var/www/html/modules/glossaire/glossaire-aff.php</b> on line {line}<br />\n")
FATAL = ("<br />\n<b>Fatal error</b>:  Uncaught TypeError: mysqli_fetch_row(): Argument #1 ($result) "
         "must be of type mysqli_result, false given in /var/www/html/modules/glossaire/"
         "glossaire-aff.php:19\nStack trace:\n#0 {main}\n  thrown in <b>/var/www/html/modules/"
         "glossaire/glossaire-aff.php</b> on line <b>19</b><br />\n")


LOGGER = ("<div class='xo-logger-error'>Error number: {num}<br />Error message: {msg}</div>\n")


def sql_error(lettre):
    """MySQL 5.x error text for a failed query (XOOPS debug logger)."""
    if RLIKE_RE.match(lettre):
        return LOGGER.format(num=1139, msg="Got error 'parentheses not balanced' from regexp")
    near = lettre[lettre.index("'"):] if "'" in lettre else lettre
    return LOGGER.format(num=1064, msg="You have an error in your SQL syntax; check the manual "
                         "that corresponds to your MySQL server version for the right syntax "
                         f"to use near '{near}' ORDER BY nom' at line 1")


def run_query(lettre):
    """Return (ok, rows) for one execution of the vulnerable WHERE clause."""
    if "'" not in lettre.replace("''", ""):
        return True, ROWS.get(lettre.replace("''", "'"), [])
    m = RLIKE_RE.match(lettre)
    if m:
        a, b, s = int(m.group(2)), int(m.group(3)), int(m.group(4))
        return a + b == s, ROWS.get(m.group(1), []) if a + b == s else []
    m = SLEEP_RE.match(lettre)
    if m:
        time.sleep(min(int(m.group(2)), 15))
        return True, []
    return False, []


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
        if url.path not in PAGES:
            self._send(404, "<html><body>Not Found</body></html>")
            return
        lettre = parse_qs(url.query, keep_blank_values=True).get("lettre", ["A"])[0]
        if MODE == "tarpit":
            if "SLEEP" in lettre.upper():
                time.sleep(8)
            self._send(200, HEAD + "<b>Glossaire</b></body></html>")
            return
        if MODE == "patched":
            lettre = re.sub(r"[^A-Za-z0-9]", "", lettre[:1])
        show = MODE in ("vuln", "vuln_php8", "vuln_norlike")
        logger = MODE == "vuln_logger"
        out = HEAD
        if MODE == "vuln_norlike" and "RLIKE" in lettre.upper():
            self._send(200, out + WARN.format(fn="row", line=19) + "</body></html>")
            return
        ok, _ = run_query(lettre)                       # COUNT(*) query
        nbe = len(ROWS.get(lettre, [])) if ok else 0
        if not ok and show:
            if MODE == "vuln_php8":
                self._send(500, out + FATAL)
                return
            out += WARN.format(fn="row", line=19)
        if not ok and logger:
            out += sql_error(lettre)
        out += "<b>Glossaire</b><br />\n"
        ok, rows = run_query(lettre)                    # SELECT * ... LIMIT query
        if not ok and show:
            out += WARN.format(fn="array", line=27)
        if not ok and logger:
            out += sql_error(lettre)
        for r in rows:
            out += f"{r}<br />\n"
        out += f"<a href='glossaire-aff.php?rechercher&lettre={lettre}'>suivant</a> ({nbe})</body></html>"
        self._send(200, out)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
