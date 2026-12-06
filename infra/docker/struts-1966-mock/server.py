#!/usr/bin/env python3
# Mock for Apache Struts2 S2-013 / S2-014 (CVE-2013-1966, CVE-2013-2115):
# OGNL evaluation of request parameters copied into an <s:url
# includeParams="all"> link. Modelled on the real struts2-blank
# example/HelloWorld.jsp (2.3.14 / 2.3.14.2) with includeParams="all".
#
# Vuln mode:    every request parameter is rendered into the English/Espanol
#               links after OGNL translation: `%{A*B}` / `${A*B}` render the
#               product; a println('<str>'+(A*B)) call on the
#               HttpServletResponse writer prints the line before the page
#               (and renders as an empty value), like real 2.3.14.
# Arith mode:   evaluates the arithmetic forms only and drops any method call
#               (e.g. a filter in front of the app) — exercises the feed's
#               QoD 75 evaluation-only branch (container_env STRUTS_1966_MODE).
# Patched mode: 2.3.14.2 behaviour — values are rendered raw, URL-encoded.
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("STRUTS_1966_MODE", "patched")
VULN_MODE = MODE in ("vuln", "arith")
EXEC_MODE = MODE == "vuln"

PATHS = ("/struts2-blank/example/HelloWorld.action", "/example/HelloWorld.action")
ARITH = re.compile(r"^[%$]\{\(?\s*(\d+)\s*\*\s*(\d+)\s*\)?\}$")
PRINTLN = re.compile(
    r"^[%$]\{#context\['com\.opensymphony\.xwork2\.dispatcher\.HttpServletResponse'\]"
    r"\.getWriter\(\)\.println\('([A-Za-z0-9]*)'\+\((\d+)\*(\d+)\)\)\}$"
)


def render(params):
    """Return (printed_prefix, query_string) the way the tag renders it."""
    printed = ""
    parts = []
    for name, value in params:
        if VULN_MODE:
            m = ARITH.match(value)
            p = PRINTLN.match(value)
            if m:
                value = str(int(m.group(1)) * int(m.group(2)))
            elif p and EXEC_MODE:
                printed += p.group(1) + str(int(p.group(2)) * int(p.group(3))) + "\n"
                value = ""
            elif p:
                value = ""
            parts.append(name + "=" + urllib.parse.quote_plus(value))
        else:
            parts.append(name + "=" + urllib.parse.quote_plus(value))
    return printed, "&amp;".join(parts)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html;charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, path, query):
        params = urllib.parse.parse_qsl(query, keep_blank_values=True)
        printed, qs = render(params)
        links = ""
        for loc, label in (("en", "English"), ("es", "Espanol")):
            q = (qs + "&amp;" if qs else "") + "request_locale=" + loc
            links += (
                "    <li>\n        <a href=\"" + path + ";jsessionid=0D52520749ECD17BC74910D93C1AD9DA?"
                + q + "\">" + label + "</a>\n    </li>\n"
            )
        return (
            printed + "\n\n<html>\n<head>\n    <title>Struts is up and running ...</title>\n"
            "</head>\n\n<body>\n<h2>Struts is up and running ...</h2>\n\n"
            "<h3>Languages</h3>\n<ul>\n" + links + "</ul>\n\n</body>\n</html>\n"
        )

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path in PATHS:
            if self.command == "POST":
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n).decode("latin-1") if n else ""
                query = query + ("&" if query and body else "") + body
            self._send(200, self._page(path, query))
        elif path in ("/", "/index.action"):
            self._send(200, "<html><body><a href=\"/struts2-blank/\">struts2-blank</a></body></html>")
        else:
            self._send(404, "<html><body><h1>HTTP Status 404 - " + path + "</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
