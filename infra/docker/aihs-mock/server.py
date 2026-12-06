#!/usr/bin/env python3
"""YABSoft Advanced Image Hosting Script (AIHS) 2.3 mock — CVE-2009-1032 / CVE-2009-4266.

Serves the AIHS pages the feeds probe, under / and /aihs/:
  gallery_list.php?gal=<gal>   gal inside a quoted string of
                               SELECT * FROM gallery WHERE id='<gal>'
  search.php?text=<text>       the search term printed back in the form's
                               value attribute and in the results text
  index.php                    landing page with the "Powered by: AIH v2.3" footer
Database behaviour reproduced from a reconstructed PHP sink on MariaDB 10.11
(mysqli, errors printed as "Invalid query: <mysqli_error>").

AIHS_MODE:
  vuln           errors shown; EXTRACTVALUE(1,CONCAT(0x7e,a*b)) raises
                 "XPATH syntax error: '~<a*b>'" (quoted payload); any other text
                 after the closing quote is a syntax error quoting it; search
                 term printed raw.
  vuln_noxpath   as vuln, on a server without EXTRACTVALUE (MySQL 5.0): that
                 call is "FUNCTION aihs.extractvalue does not exist".
  vuln_blind     database errors hidden; only the derived-table SLEEP(n)
                 is observable (sleeps once, even with no rows).
  vuln_blind_x2  as vuln_blind, gal reused in a second query (2n seconds).
  vuln_blind_redirect  as vuln_blind, but an unknown gallery (no row) is
                 answered with a 302 to index.php — only gal=3 gives a 200.
  quote_escaped  SQL patched; search escapes only the double quote (&quot;),
                 leaving < > raw — still XSS in the results text.
  attr_only      SQL patched; search term printed only inside the input's
                 value attribute, &quot;-escaped — not executable, must stay clean.
  attr_single    SQL patched; term printed only inside a single-quoted value
                 attribute, single quote escaped (&#039;), " < > raw — not
                 executable, must stay clean.
  static         SQL patched; search escapes the term, but the page always
                 carries a fixed "><script>alert(123456)</script> — clean.
  tarpit         not AIHS-vulnerable: a WAF delaying every request carrying
                 SLEEP by the same 8 s, errors hidden, search escaped — clean.
  patched        gal cast to an integer, search term htmlspecialchars()-escaped.
"""
import os
import re
import time
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("AIHS_MODE", "patched")
DIRS = ("", "/aihs")
SQL_VULN = MODE in ("vuln", "vuln_noxpath", "vuln_blind", "vuln_blind_x2", "vuln_blind_redirect")
SHOW_ERRORS = MODE in ("vuln", "vuln_noxpath")

FOOTER = ('<br><center>Powered by: <B><a href="http://yabsoft.com">AIH v2.3</a></B>'
          '</center></body></html>')
HEAD = '<html><head><title>{}</title></head><body>'
GALLERIES = {"3": "demo"}

# Text after the closing quote of id='<gal>'.
XV_RE = re.compile(r"^\s*AND\s+extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)\s+AND\s+'x'='x$", re.I)
SLEEP_RE = re.compile(r"^\s*OR\s+\(\s*SELECT\s+\*\s+FROM\s+\(\s*SELECT\s*\(\s*SLEEP\s*\(\s*(\d+)\s*\)\s*\)\s*\)\s*\w+\s*\)\s+AND\s+'x'='x$", re.I)


def run_query(gal):
    """(error message or None, rows) for SELECT * FROM gallery WHERE id='<gal>'."""
    if "'" not in gal:
        return None, [GALLERIES[gal]] if gal in GALLERIES else []
    rest = gal[gal.index("'") + 1:]
    m = XV_RE.match(rest)
    if m:
        if MODE == "vuln_noxpath":
            return "FUNCTION aihs.extractvalue does not exist", []
        return f"XPATH syntax error: '~{int(m.group(1)) * int(m.group(2))}'", []
    s = SLEEP_RE.match(rest)
    if s:
        queries = 2 if MODE == "vuln_blind_x2" else 1
        time.sleep(min(int(s.group(1)), 15) * queries)
        return None, []
    return ("You have an error in your SQL syntax; check the manual that corresponds to your "
            f"MariaDB server version for the right syntax to use near '{(rest + chr(39))[:80]}' "
            "at line 1"), []


def search_page(text):
    if MODE in ("vuln", "vuln_noxpath", "vuln_blind", "vuln_blind_x2"):
        attr = body = text
    elif MODE == "quote_escaped":
        attr = body = text.replace('"', "&quot;")
    elif MODE == "attr_only":
        attr, body = text.replace('"', "&quot;"), "your search"
    elif MODE == "attr_single":
        out = HEAD.format("Search images")
        out += f"<form action='search.php'><input type='text' name='text' value='{text.replace(chr(39), '&#039;')}'>"
        out += "<input type='submit' name='dosearch' value='Search'></form><p>No images found.</p>"
        return out + FOOTER
    else:
        attr = body = escape(text, quote=True)
    out = HEAD.format("Search images")
    out += f'<form action="search.php"><input type="text" name="text" value="{attr}">'
    out += '<input type="submit" name="dosearch" value="Search"></form>'
    out += f"<p>No images found for: <b>{body}</b></p>"
    if MODE == "static":
        out += '<!-- banner --><div id="ad">"><script>alert(123456)</script></div>'
    return out + FOOTER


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
        d, _, page = url.path.rpartition("/")
        if d not in DIRS:
            self._send(404, "<html><body>Not Found</body></html>")
            return
        if page in ("", "index.php"):
            self._send(200, HEAD.format("Advanced Image Hosting Script") + "<h3>Upload your images</h3>" + FOOTER)
        elif page == "search.php":
            self._send(200, search_page(qs.get("text", [""])[0]))
        elif page == "gallery_list.php":
            self._gallery(qs.get("gal", [""])[0])
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def _gallery(self, gal):
        out = HEAD.format("Gallery list")
        if MODE == "tarpit":
            if "SLEEP" in gal.upper():
                time.sleep(8)
            gal = str(int(gal)) if gal.isdigit() else "0"
        elif not SQL_VULN:
            m = re.match(r"\s*(\d+)", gal)  # PHP (int) cast
            gal = m.group(1) if m else "0"
        err, rows = run_query(gal)
        if err:
            if SHOW_ERRORS:
                out += "Invalid query: " + err
            self._send(200, out + FOOTER)
            return
        if not rows and MODE == "vuln_blind_redirect":
            self.send_response(302)
            self.send_header("Location", "index.php")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        for name in rows:
            out += f"<h2>{escape(name)}</h2>"
        self._send(200, out + FOOTER)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
