#!/usr/bin/env python3
# Mock for phpLDAPadmin 1.2.0-1.2.1.1 masort() PHP code injection (CVE-2011-4075).
#
# The real htdocs/cmd.php?cmd=query_engine passes the "orderby" request value
# (exploded on ",") to masort(), which builds the body of a create_function()
# sort callback with the value spliced in unquoted ("$a->$key"). A value such as
#     foo));}}print 123*456;die;/*
# closes the callback and runs the injected PHP while the sort function is
# created. 1.2.2 rejects any sortby that is not /^[a-zA-Z0-9_]+(\([a-zA-Z0-9_,]*\))?$/.
# cmd.php needs the PLASESSID session index.php hands out (no session -> redirect).
#
# PLA_MODE  vuln (1.2.1.1) | patched (1.2.2)
# PLA_LB    "1": a load-balancer cookie is set AFTER PLASESSID
# PLA_DIR   install path, default "/phpldapadmin"; other paths answer 404
import os
import re
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PLA_MODE", "patched")
LB = os.environ.get("PLA_LB", "") == "1"
DIR = os.environ.get("PLA_DIR", "/phpldapadmin")
SESSIONS = set()
FILTER = re.compile(r"^[a-zA-Z0-9_]+(\([a-zA-Z0-9_,]*\))?$")
# the code the spliced value turns into: "));}}" then print/echo of an expression
INJECT = re.compile(r"\)\);\}\}\s*(?:print|echo)\s+([0-9*+\- ]+?)\s*;\s*die\s*;")


def page(body):
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n<html xmlns="http://www.w3.org/1999/xhtml">\n'
        "<head><title>phpLDAPadmin (1.2.1.1)</title></head>\n<body>"
        '<div id="main_page">' + body + "</div></body></html>"
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", 'text/html; charset="UTF-8"')
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _session(self):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "PLASESSID" and v in SESSIONS:
                return True, []
        sid = secrets.token_hex(16)
        SESSIONS.add(sid)
        hdrs = [("Set-Cookie", "PLASESSID=%s; path=/" % sid)]
        if LB:
            hdrs.append(("Set-Cookie", "LBROUTE=node1; path=/"))
        return False, hdrs

    def _handle(self, params):
        path = urlsplit(self.path).path
        script = path[len(DIR):] if path.startswith(DIR + "/") else None
        if script in ("/", ""):
            script = "/index.php"
        if script not in ("/index.php", "/cmd.php"):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        valid, hdrs = self._session()
        if script == "/index.php":
            self._send(200, page("Use the menu to the left to navigate"), hdrs)
            return
        if not valid:
            self._send(302, "", hdrs + [("Location", "index.php")])
            return
        if params.get("cmd") == "query_engine" and "orderby" in params:
            orderby = params["orderby"]
            m = INJECT.search(orderby)
            if MODE == "vuln" and m and "," not in orderby:
                # the injected print runs inside create_function(); die ends the reply
                try:
                    expr = m.group(1)
                    if re.fullmatch(r"\d+\*\d+", expr.replace(" ", "")):
                        a, b = expr.replace(" ", "").split("*")
                        self._send(200, str(int(a) * int(b)))
                        return
                except ValueError:
                    pass
            if MODE == "patched" and not FILTER.match(orderby):
                pass  # masort() returns early; the query page renders normally
        self._send(200, page("Query results"))

    def do_GET(self):
        self._handle(dict(parse_qsl(urlsplit(self.path).query, keep_blank_values=True)))

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n).decode("latin-1")
        params = dict(parse_qsl(urlsplit(self.path).query, keep_blank_values=True))
        params.update(dict(parse_qsl(body, keep_blank_values=True)))
        self._handle(params)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
