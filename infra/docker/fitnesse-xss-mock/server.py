#!/usr/bin/env python3
"""FitNesse replace action mock (CVE-2024-23604), shaped like the pages of the official releases.

FITNESSE_MODE  vuln     title carries searchString / replacementString unescaped
               context  the same wiki mounted under /fitnesse
               auth     editing needs a login: 401
               escaped  a site that escapes both values
               other    an unrelated site that answers every path with a home page
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("FITNESSE_MODE", "vuln")
ROOT = "/fitnesse" if MODE == "context" else ""


class Handler(BaseHTTPRequestHandler):
    server_version = "FitNesse-v20261101" if MODE != "other" else "nginx"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "other":
            return self._send(200, "<html><title>Intranet</title>Welcome</html>")
        if url.path != ROOT + "/FrontPage":
            return self._send(404, "<html><title>Not Found</title></html>")
        if query.get("responder") != ["replace"]:
            return self._send(200, '<html><title>FrontPage</title><span class="d-none">FitNesse</span></html>')
        if MODE == "auth":
            return self._send(401, "<html><title>Authentication required</title></html>")
        search = query.get("searchString", [""])[0]
        replacement = query.get("replacementString", ["null"])[0]
        if MODE == "escaped":
            search, replacement = html.escape(search), html.escape(replacement)
        self._send(200, '<!DOCTYPE html>\n<html>\n <head>\n  <title>Replacing matching content "%s" with content "%s"</title>\n'
                        ' </head>\n <body><span class="d-none">FitNesse</span><p>Replaced 0 matches for your search.</p></body>\n</html>'
                   % (search, replacement))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
