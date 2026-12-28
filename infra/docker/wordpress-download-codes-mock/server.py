#!/usr/bin/env python3
"""WordPress mock with the WP Download Codes form, its REST page listing and README.txt."""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("MOCK_MODE", "patched") == "vuln"
# "": the real product; "subdir": installed under /blog; "noform": no page carries the shortcode;
# "other": another plugin's form and readme; "catchall": one page for every path, echoing the request
VARIANT = os.environ.get("MOCK_VARIANT", "")


def form(value):
    # WordPress adds slashes to $_GET
    value = value.replace('\\', '\\\\').replace('"', '\\"')
    if not VULN_MODE:
        value = html.escape(value)
    return ('<div class="dc-download-code"><form action="" name="dc_form" method="post"><p>'
            '<input type="hidden" name="submitted_release_all" value="all" />Enter download code: '
            '<input type="text" name="code_all" value="%s" size="20" /> '
            '<input type="submit" name="submit_all" value="Submit" /></p></form></div>') % value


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
        if VARIANT == "catchall":
            return self._send(200, "<html><body>You asked for %s</body></html>" % self.path)
        root = "/blog" if VARIANT == "subdir" else ""
        if not url.path.startswith(root + "/"):
            return self._send(404, "Not found")
        path = url.path[len(root):]
        if path == "/wp-json/wp/v2/pages":
            content = "<p>Hello</p>" if VARIANT == "noform" else form("")
            link = "http://%s%s/get-it/" % (self.headers.get("Host", "localhost"), root)
            pages = [{"link": link, "content": {"rendered": content, "protected": False}}]
            return self._send(200, json.dumps(pages, separators=(",", ":")).replace("/", "\\/"),
                              "application/json; charset=UTF-8")
        if path == "/get-it/" and VARIANT != "noform":
            page = form(query.get("yourcode", [""])[0])
            if VARIANT == "other":
                page = page.replace("dc_form", "other_form")
            return self._send(200, "<html><body>%s</body></html>" % page)
        if path == "/wp-content/plugins/wp-download-codes/README.txt":
            version = "2.5.4" if VULN_MODE else "2.5.5"
            contributor = "someone" if VARIANT == "other" else "misanthrop"
            return self._send(200, "=== Plugin Name ===\nContributors: %s\nStable tag: %s\n\n"
                              "The plugin manages download codes.\n\n== Changelog ==\n\n= %s =\n* Release.\n"
                              % (contributor, version, version), "text/plain")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
