#!/usr/bin/env python3
"""WordPress CM Download Manager mock — CVE-2014-8877.

Emulates the /cmdownloads/ archive page of the plugin. Its search form shows
get_search_query(), and the plugin (<= 2.0.3) builds that filter with
    create_function('$q', 'return "' . stripslashes($_GET['CMDsearch']) . '";')

vuln mode (CMDM_MODE=vuln): the search term is "compiled" like PHP would:
  * ".print("<str>".(A*B))."  -> prints <str><A*B> at filter time
  * ".phpinfo()."             -> prints a phpinfo() page head (NASL payload)
  * anything else breaking out of the string -> PHP parse error page
  * a plain term              -> echoed back in the search box
patched mode (2.0.4): the term is only reflected, HTML-escaped, in the search
box — the injected payload shows up verbatim, never evaluated.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

VULN_MODE = os.environ.get("CMDM_MODE", "patched") == "vuln"

PAGE_PATHS = {"/cmdownloads/", "/wordpress/cmdownloads/"}

PRINT_RE = re.compile(r'^"\s*\.\s*print\s*\(\s*"([A-Za-z0-9_]*)"\s*\.\s*\(\s*(\d+)\s*\*\s*(\d+)\s*\)\s*\)\s*\.\s*"$')
PHPINFO_RE = re.compile(r'^"\s*\.\s*phpinfo\s*\(\s*\)\s*\.\s*"$')


def page(printed, box):
    return ("<!DOCTYPE html><html><head><title>Downloads | Blog</title></head><body>"
            f"{printed}"
            '<div class="cmdm-downloads-archive"><form method="get" action="/cmdownloads/">'
            f'<input type="text" name="CMDsearch" value="{html.escape(box, quote=True)}" />'
            '<input type="submit" value="Search" /></form>'
            '<p>No downloads found.</p></div></body></html>')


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
        if url.path not in PAGE_PATHS:
            self._send(404, "<html><body>Page not found</body></html>")
            return
        term = parse_qs(url.query, keep_blank_values=True).get("CMDsearch", [""])[0]
        if not VULN_MODE or '"' not in term:
            self._send(200, page("", term))
            return
        m = PRINT_RE.match(term)
        if m:
            printed = m.group(1) + str(int(m.group(2)) * int(m.group(3)))
            self._send(200, page(printed, "1"))
            return
        if PHPINFO_RE.match(term):
            self._send(200, page("<html><head><title>phpinfo()</title></head>", "1"))
            return
        self._send(200, "<b>Parse error</b>: syntax error in "
                        "/var/www/html/wp-content/plugins/cm-download-manager/lib/"
                        "controllers/CmdownloadController.php(158) : runtime-created function")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
