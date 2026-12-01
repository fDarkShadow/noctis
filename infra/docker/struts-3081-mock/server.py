#!/usr/bin/env python3
# Mock for CVE-2016-3081 (Apache Struts2 S2-032 — OGNL injection through the
# Dynamic Method Invocation `method:` prefix). Detection target of OpenVAS NASL
# 2016/apache/gb_struts_s2-032_active.nasl.
#
# Both modes serve the Struts2 Showcase app at /struts2-showcase/*.action
# (a generic 200 page). /index.action and /login.action are 404, so the feed
# has to walk its path list to reach the showcase fallback.
#
# Vuln mode:    a showcase *.action request whose query starts with `method:`
#               and carries the S2-032 expression (DEFAULT_MEMBER_ACCESS +
#               getResponse().getWriter()) is "evaluated": the mock reads the
#               two addends from `new java.lang.Integer(X+Y)` and the flag from
#               the `#parameters.<name>[0]` request parameter, and answers 200
#               with <flag><X+Y><flag> — what the writer.print() calls produce
#               on a real vulnerable Struts. Nothing else is echoed, so a hit
#               requires the per-run random values to round-trip.
# Patched mode: same pages, the `method:` prefix is ignored (DMI fixed), the
#               generic action page is returned with no evaluated sum.
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("STRUTS_3081_MODE", "patched") == "vuln"

ACTION_PAGE = (
    "<!DOCTYPE html>\n<html><head><title>Struts2 Showcase</title></head>\n"
    "<body><h1>Struts Showcase</h1>\n"
    "<p>Welcome to the Struts 2 Showcase application.</p>\n"
    "</body></html>\n"
)

SUM_RE = re.compile(r"new java\.lang\.Integer\((\d+)\+(\d+)\)")
PARAM_RE = re.compile(r"#parameters\.(\w+)\[0\]")


def evaluate_dmi(raw_query):
    """Return <flag><sum><flag> when the query is the S2-032 expression, else None."""
    if not raw_query.startswith("method:"):
        return None
    # Struts splits parameters on '&' first, then URL-decodes each value.
    parts = raw_query.split("&")
    expr = urllib.parse.unquote(parts[0][len("method:"):])
    if "DEFAULT_MEMBER_ACCESS" not in expr or "getResponse().getWriter()" not in expr:
        return None
    m_sum = SUM_RE.search(expr)
    m_param = PARAM_RE.search(expr)
    if not m_sum or not m_param:
        return None
    params = urllib.parse.parse_qs("&".join(parts[1:]))
    flag = params.get(m_param.group(1), [None])[0]
    if flag is None:
        return None
    total = int(m_sum.group(1)) + int(m_sum.group(2))
    return f"{flag}{total}{flag}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path.startswith("/struts2-showcase/") and path.endswith(".action"):
            out = evaluate_dmi(query) if VULN_MODE else None
            if out is not None:
                self._send(200, out, "text/plain")
            else:
                self._send(200, ACTION_PAGE)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length > 0:
            self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
