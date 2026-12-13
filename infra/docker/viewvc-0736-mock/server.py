#!/usr/bin/env python3
"""ViewVC mock — CVE-2010-0736 (view_queryform XSS, fixed in 1.0.10 / 1.1.4).

Markup follows ViewVC 1.1.x: every page carries `<meta name="generator" content="ViewVC X" />`
and the "Powered by" footer; the root listing links each root as `?root=<name>`;
`?view=queryform&root=<name>&file=X` prints the query form whose text inputs hold the request
values (templates/query_form.ezt: `<input type="text" name="file" value="[file]" />`).

VIEWVC_MODE: vuln (values printed raw, 1.1.3) | patched (values HTML-escaped, 1.1.4)
VIEWVC_DIR : script path (default /viewvc)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus
from mocklib import serve

MODE = os.environ.get("VIEWVC_MODE", "patched")
DIR = os.environ.get("VIEWVC_DIR", "/viewvc").rstrip("/")
VERSION = "1.1.3" if MODE == "vuln" else "1.1.4"

HEAD = ('<?xml version="1.0"?><html><head><meta name="generator" content="ViewVC %s" />'
        "<title>%%s</title></head><body>" % VERSION)
FOOT = ('<hr /><address>Powered by <a href="http://viewvc.tigris.org/">ViewVC %s</a></address>'
        "</body></html>" % VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path != DIR + "/":
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        q = {}
        for kv in query.split("&"):
            k, _, v = kv.partition("=")
            q.setdefault(unquote_plus(k), unquote_plus(v))
        if q.get("view") == "queryform":
            if q.get("root") != "project":
                return self._send(200, HEAD % "Error" + "<p>No root selected.</p>" + FOOT)
            val = lambda n: q.get(n, "") if MODE == "vuln" else html.escape(q.get(n, ""))
            form = "".join('<input type="text" name="%s" value="%s" /><br />' % (n, val(n))
                           for n in ("branch", "dir", "file", "who", "comment"))
            return self._send(200, HEAD % "Query form" + "<form>" + form + "</form>" + FOOT)
        return self._send(200, HEAD % "Repository Listing"
                          + '<h1>Repository Listing</h1><a href="%s/?root=project">project</a>' % DIR + FOOT)

    def do_HEAD(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
