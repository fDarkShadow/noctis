#!/usr/bin/env python3
"""CMS Faethon 2.2 Ultimate (PHP + MySQL) mock — CVE-2009-5094.

info.php splices item into  SELECT * FROM fa_items WHERE id='<item>'  and prints
the MySQL error when the query fails.

FAETHON_MODE:
  vuln      item spliced raw, MySQL >= 5.1 (EXTRACTVALUE computed error).
  vuln_old  MySQL 5.0: no EXTRACTVALUE, only the stray-quote syntax error.
  patched   item escaped — never an SQL error.
  generic   not Faethon: same info.php?item= SQLi, no Faethon branding — clean.
  alwayserr not exploitable: info.php always prints a fixed SQL error — clean.
FAETHON_DIR: install dir (default "" = web root; e.g. /faethon).
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("FAETHON_MODE", "patched")
BASE = os.environ.get("FAETHON_DIR", "")

PAGE = """<html><head><title>Site</title></head><body>
<div id="content">{content}</div>
<div id="footer">Powered by <a href="http://www.cmsfaethon.org">CMS Faethon</a> 2.2.0 Ultimate</div>
</body></html>
"""
GENERIC = "<html><head><title>My Site</title></head><body>{content}</body></html>"

SYNTAX = ("You have an error in your SQL syntax; check the manual that corresponds "
          "to your MySQL server version for the right syntax to use near '%s' at line 1")
XV = re.compile(r"x' AND extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\) AND '1'='1|"
                r"extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)", re.I)


def tpl():
    return GENERIC if MODE == "generic" else PAGE


def sql_error(val):
    if "'" not in val and not val.lower().startswith("extractvalue"):
        return None
    m = XV.fullmatch(val)
    if m:
        if MODE == "vuln_old":
            return "FUNCTION faethon.extractvalue does not exist"
        a, b = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
        return "XPATH syntax error: '~%d'" % (int(a) * int(b))
    if "'" in val:
        return SYNTAX % (val[val.index("'") + 1:] + "'")[:80]
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=iso-8859-1"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        if u.path in (BASE + "/index.php", BASE + "/") or (BASE == "" and u.path == "/"):
            self._send(200, tpl().format(content="<h1>Welcome</h1>"))
        elif u.path == BASE + "/info.php":
            item = q.get("item", "")
            if MODE == "alwayserr":
                self._send(200, PAGE.format(content="<b>%s</b>" % (SYNTAX % "")))
                return
            if MODE in ("vuln", "vuln_old", "generic"):
                err = sql_error(item)
                if err:
                    self._send(200, tpl().format(content="<b>MySQL Error:</b> " + html.escape(err, quote=False)))
                    return
            self._send(200, tpl().format(content="<p>Item %s not found.</p>" % html.escape(item)))
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
