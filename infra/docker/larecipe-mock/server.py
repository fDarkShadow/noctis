#!/usr/bin/env python3
import os, re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# LaRecipe documentation page. vuln: the query string is compiled with the page, so {{a*b}} is computed;
# patched: anchor links keep the path only; reflect: the query is copied without being compiled.
MODE = os.environ.get("LARECIPE_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body=b"", ct="text/plain", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        from urllib.parse import unquote
        path, _, query = self.path.partition("?")
        if path == "/docs":
            return self._send(302, "", "text/html", [("Location", "/docs/1.0/overview")])
        if path != "/docs/1.0/overview":
            return self._send(404, "not found")
        link = path
        if query and MODE == "vuln":
            link += "?" + re.sub(r"\{\{(\d+)\*(\d+)\}\}", lambda m: str(int(m.group(1)) * int(m.group(2))), unquote(query))
        elif query and MODE == "reflect":
            link += "?" + query
        self._send(200, '<html><body><div class="larecipe"><h1><a href="%s#section-1">Overview</a></h1></div></body></html>' % link, "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
