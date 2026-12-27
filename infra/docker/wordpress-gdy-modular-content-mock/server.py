#!/usr/bin/env python3
"""WordPress with the GDY Modular Content plugin.

MOCK_MODE: vuln (0.9.92), patched (0.9.93, link escaped), noreadme (0.9.92 without readme.txt),
noplink (old theme without footer link, readme only), inactive (readme left, plugin not active),
other (another plugin's readme), catchall (the same page for every path).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
README = "%s/wp-content/plugins/gdy-modular-content/readme.txt"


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

    def _page(self):
        preview = "gdymc_hardpreview=1" in self.headers.get("Cookie", "")
        link = ""
        if MODE in ("vuln", "patched", "noreadme") and preview:
            # add_query_arg() decodes the parameter names of the request and leaves them as they are.
            query = unquote(urlsplit(self.path).query)
            url = "http://%s/?%s&gdymc_hardpreview=0" % (self.headers.get("Host", ""), query)
            if MODE == "patched":
                url = html.escape(url.replace("<", "").replace(">", "").replace('"', ""))
            link = '<a id="gdymc_exit_hardpreview" href="%s">Exit preview</a>' % url
        cls = "home" if MODE == "inactive" else "home gdymc_visitor"
        return '<!DOCTYPE html><html><body class="%s">\n%s\n</body></html>' % (cls, link)

    def do_GET(self):
        path = urlsplit(self.path).path
        version = "0.9.93" if MODE == "patched" else "0.9.92"
        if MODE == "catchall":
            self._send(200, "<html><body>Stable tag: 0.9.92</body></html>")
        elif path == PREFIX + "/":
            self._send(200, self._page())
        elif path == README % PREFIX and MODE != "noreadme":
            title = "Another Plugin" if MODE == "other" else "GDY Modular Content"
            self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version), "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
