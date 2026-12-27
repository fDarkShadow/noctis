#!/usr/bin/env python3
"""Link Library search form mock (CVE-2024-24879, CVE-2024-29123, CVE-2024-13404, CVE-2024-2325).

/links/ renders the [link-library-search] form. link_price and searchll are echoed into it with a
backslash before quotes (WordPress slashing); vuln mode leaves them unescaped, patched mode turns
the quotes into entities. With LL_DEBUG=1 a POSTed searchll is dumped into an HTML comment
(library debug mode), raw in vuln mode and entity-escaped in patched mode.
/filters/ renders the [link-library-filters] box: vuln mode writes searchll unquoted into its script,
patched mode keeps it inside the string literal. LL_VERSION is the version the readme announces.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LINKLIB_MODE", "patched") == "vuln"
DEBUG = os.environ.get("LL_DEBUG", "") == "1"
VERSION = os.environ.get("LL_VERSION", "7.5.13" if VULN else "7.6.1")


def echo(value):
    value = value.replace("<", "").replace(">", "")
    value = value.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
    if not VULN:
        value = value.replace('"', "&quot;").replace("'", "&#039;")
    return value


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/wp-content/plugins/link-library/readme.txt":
            self._send(200, f"=== Link Library ===\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Release.\n", "text/plain")
        elif url.path == "/":
            self._send(200, '<html><body><a href="/links/">Links</a> <a href="/filters/">Filters</a></body></html>')
        elif url.path == "/links/":
            text = echo(query.get("searchll", [""])[0]) or "Search..."
            price = echo(query.get("link_price", [""])[0])
            hidden = f'<input type="hidden" name="link_price" value="{price}" />' if price else ""
            self._send(200, '<html><body><form method="get" id="llsearch">\n<div>\n'
                       f"<input type='text' onfocus=\"this.value=''\" value='{text}' name='searchll' id='searchll' />{hidden}"
                       "<input type='submit' id='searchbutton' value='Search' /></div>\n</form></body></html>")
        elif url.path == "/filters/":
            value = query.get("searchll", [""])[0].replace("<", "").replace(">", "")
            value = value.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
            tail = ""
            if value:
                tail = f" + '&searchll='{value}'" if VULN else f" + '&searchll={value}'"
            self._send(200, '<html><body><div class="linklibrary-filters"><fieldset><legend>Filters</legend>\n'
                       "<script type=\"text/javascript\">jQuery('.link_price').click( function() {\n"
                       f"\twindow.location.href = '//' + location.host + location.pathname + '?'{tail};\n"
                       "});\n</script></fieldset></div></body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        value = parse_qs(self.rfile.read(length).decode()).get("searchll", [""])[0]
        if urlsplit(self.path).path != "/links/":
            return self._send(404, "Not found")
        dump = ""
        if DEBUG:
            if not VULN:
                value = html.escape(value)
            dump = f"<!-- Link Query: Array\n(\n    [s] => {value}\n)\n-->"
        self._send(200, f"<html><body>{dump}<p>Search results</p></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
