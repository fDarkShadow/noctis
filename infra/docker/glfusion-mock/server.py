#!/usr/bin/env python3
"""glFusion mock — search.php 'order' parameter SQL injection (CVE-2009-4796).

glFusion 1.1.2 and earlier append the 'order' request parameter, filtered only
by COM_applyFilter() (cut at the first ' " ` ; , or \\, "/*..." dropped), to the
ORDER BY clause of the search queries (ListFactory::ExecuteQueries). On a
failing query glFusion die()s with "An SQL error has occurred. Please see
error.log for details." (or "<errno>: <error>" when SQL errors are displayed).
The sorted query only runs when the search found rows.

This mock emulates what MySQL does with the sort key: a known result column
sorts fine, "(SELECT 1 UNION SELECT 2 FROM DUAL WHERE A=B)" fails with error
1242 when A == B (two rows) and sorts fine when A != B, any other expression
is treated as an unknown column (error 1054).

Modes (GLFUSION_MODE):
  vuln          glFusion 1.1.2, one published story, injectable 'order'.
  vuln_verbose  same, with SQL errors displayed ("1242: Subquery returns ...").
  vuln_noproof  glFusion 1.1.2 with no published story (the sorted query never
                runs), index.php shows "glFusion v1.1.2" -> only the version
                fallback can fire.
  noproof_fixed glFusion 1.1.3 with no published story, index.php shows
                "glFusion v1.1.3" -> the version fallback must stay silent.
  patched       glFusion 1.1.3: an unknown 'order' value sorts by date DESC.
  always_error  search.php always answers the SQL error page (broken site):
                the FALSE control fails too -> no proof.
  reflector     not glFusion: echoes the request line in every page.
GLFUSION_DIR (default "/glfusion") is the install directory; "" = web root.
"""
import os
import re
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("GLFUSION_MODE", "patched")
BASE = os.environ.get("GLFUSION_DIR", "/glfusion").rstrip("/")
VULN = MODE in ("vuln", "vuln_verbose", "vuln_noproof")
SHOW_VERSION = {"vuln_noproof": "1.1.2", "noproof_fixed": "1.1.3"}.get(MODE, "")
STORIES = [] if MODE in ("vuln_noproof", "noproof_fixed") else ["Welcome to glFusion"]
COLUMNS = ("title", "date", "uid", "hits", "description")
SUBQ = re.compile(r"^\(SELECT 1 UNION SELECT 2 FROM DUAL WHERE (\d+)=(\d+)\)$", re.I)

# The 1.1.x default theme footer reads "Powered by glFusion" (no version);
# SHOW_VERSION adds the "glFusion vX.Y.Z" form a custom footer may print.
FOOTER = ('<div id="footer">Copyright &copy; 2009 Example Site &bull; '
          'Powered by <a href="http://www.glfusion.org">glFusion</a>'
          + (f' (glFusion v{SHOW_VERSION})' if SHOW_VERSION else '') + '</div>')


def apply_filter(p):
    """COM_applyBasicFilter() of glFusion 1.1.2 (non-numeric branch)."""
    p = re.sub(r"<[^>]*>", "", p)
    p = re.sub(r"/\*.*", "", p, flags=re.S)
    for ch in ("'", '"', "`", ";", ",", "\\"):
        p = p.split(ch)[0]
    return p


def page(body):
    return ("<html><head><title>Example Site - Search Results</title></head><body>"
            + body + FOOTER + "</body></html>")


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

    def _sql_error(self, errno, msg):
        if MODE == "vuln_verbose":
            self._send(200, f"{errno}: {msg}")
        else:
            self._send(200, "An SQL error has occurred. Please see error.log for details.")

    def _search(self, qs):
        if qs.get("mode", [""])[0] != "search":
            return self._send(200, page('<form action="search.php"><input name="query"></form>'))
        if MODE == "always_error":
            return self._sql_error(1146, "Table 'gl.gl_stories' doesn't exist")
        listing = "".join(f"<p><b>{escape(t)}</b></p>" for t in STORIES)
        head = f"<p>Search criteria: Exact phrase ''. Found {len(STORIES)} matches.</p>"
        if not STORIES:
            return self._send(200, page(head + "<p>No matches found</p>"))
        order = apply_filter(qs.get("order", ["date"])[0])
        if VULN and order not in COLUMNS and not order.isdigit():
            m = SUBQ.match(order.strip())
            if m is None:
                return self._sql_error(1054, f"Unknown column '{order}' in 'order clause'")
            if m.group(1) == m.group(2):
                return self._sql_error(1242, "Subquery returns more than 1 row")
        self._send(200, page(head + listing))

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "reflector":
            return self._send(200, "<html><body>You asked for "
                              + escape(unquote(self.path)) + "</body></html>")
        qs = parse_qs(parts.query, keep_blank_values=True)
        path = parts.path
        if path in (BASE + "/", BASE + "/index.php") or (BASE == "" and path == "/"):
            return self._send(200, page("<h1>Welcome to glFusion</h1>"))
        if path == BASE + "/search.php":
            return self._search(qs)
        self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
