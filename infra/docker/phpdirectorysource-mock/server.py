#!/usr/bin/env python3
"""Mock for phpDirectorySource 1.x (Web Business Directory) — search.php 'st'
SQL injection (CVE-2009-4680) and reflected XSS (CVE-2009-4681).

The product source is not publicly reachable any more; the request shapes
follow the public advisory (EDB-9226):
  search.php?sa=site&sk=a&nl=11&st=XX' union select version()/*
  search.php?sa=site&sk=a&nl=11&st="><script>alert(document.cookie);</script>
index.php always carries the "Copyright 2005-2006 phpDirectorySource" footer.

Modes (PDS_MODE):
  vuln     st goes into a single-quoted LIKE of two queries (count + list):
               ... WHERE (title LIKE '%<st>%' OR descr LIKE '%<st>%') ...
           A quote in st breaks out of the string; errors go to the page
           ("die(mysql_error())"): extractvalue(1,concat(0x7e,A*B)) gives the real MariaDB/MySQL
           "XPATH syntax error: '~<A*B>'", SLEEP(n) sleeps n s per query, any
           odd number of quotes a generic syntax error. st is printed raw in
           the search box value="..." and in the "Results for" line.
  hidden   vuln, but SQL errors are hidden (empty result list); SLEEP still
           runs, once per query (2 queries → 2 × n).
  patched  st is escaped (mysql_real_escape_string) and printed through
           htmlspecialchars(): no error, no delay, no raw markup.
  tarpit   patched, but every search whose st holds a quote is delayed by the
           same 7 s (WAF/IPS tarpit) — a constant delay is no SQL proof.
  reflect  patched SQL; st printed raw only inside a single-quoted attribute
           (only ' escaped) — not executable as an element.
PDS_DIR (e.g. /pds) serves the application under a sub-directory.
"""
import html
import os
import re
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("PDS_MODE", "patched")
BASE = os.environ.get("PDS_DIR", "").rstrip("/")
FOOTER = ('<div class="footer">Copyright 2005-2006 phpDirectorySource&trade;, '
          'all rights reserved</div>')
SQL_VULN = MODE in ("vuln", "hidden")


def page(title, body):
    return ("<html><head><title>%s - Web Business Directory</title></head><body>"
            "<h1>Web Business Directory</h1>%s%s</body></html>" % (title, body, FOOTER))


def run_query(st):
    """Emulate one query; return an error string, or None. Sleeps for SLEEP()."""
    if not SQL_VULN or "'" not in st:
        return None
    m = re.search(r"(?i)extractvalue\(\s*1\s*,\s*concat\(\s*0x7e\s*,\s*(\d+)\s*\*\s*(\d+)\s*\)\s*\)", st)
    if m:
        return "XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2)))
    m = re.search(r"(?i)\(\s*select\s+0\s+from\s+\(\s*select\s+sleep\((\d+)\)\s*\)\s*\w+\s*\)\s*=\s*0", st)
    if m:
        time.sleep(int(m.group(1)))
        return None
    if st.count("'") % 2 == 0:
        return None  # balanced breakout of something else: runs, matches nothing
    return ("You have an error in your SQL syntax; check the manual that corresponds "
            "to your MySQL server version for the right syntax to use near '%s%%'' at line 1"
            % st[st.index("'") + 1:][:60])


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
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if BASE:
            if not path.startswith(BASE + "/"):
                return self._send(404, "<h1>Not Found</h1>")
            path = path[len(BASE):]
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        if path in ("/", "/index.php"):
            return self._send(200, page("Home", '<form action="search.php"><input name="st"></form>'
                                        "<p>Browse categories</p>"))
        if path == "/search.php":
            st = qs.get("st", [""])[0]
            if MODE == "tarpit" and "'" in st:
                time.sleep(7)
            err = None
            for _ in range(2):  # count query, then list query
                err = run_query(st)
                if err:
                    break
            if MODE in ("vuln", "hidden"):
                shown = st
                box = '<input type="text" name="st" value="%s">' % st
            elif MODE == "reflect":
                shown = html.escape(st)
                box = "<input type='text' name='st' value='%s'>" % st.replace("'", "&#39;")
            else:
                shown = html.escape(st)
                box = '<input type="text" name="st" value="%s">' % html.escape(st)
            if err and MODE == "vuln":
                return self._send(200, "Invalid query: " + err)
            return self._send(200, page("Search", '<form action="search.php">%s</form>'
                                        "<p>Results for %s: 0 sites found.</p>" % (box, shown)))
        return self._send(404, "<h1>Not Found</h1>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
