#!/usr/bin/env python3
"""Gitblit repository list and log page (CVE-2025-50978).
GB_MODE: vuln writes the branch of /log/ into the RSS link unescaped, patched escapes it and announces 1.10.1.
GB_REPOS: none hides every repository, empty-first lists a repository without commits first. GB_DIR: context path."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("GB_MODE", "patched")
DIR = os.environ.get("GB_DIR", "/")
REPOS = os.environ.get("GB_REPOS", "one")
VERSION = os.environ.get("GB_VERSION", "1.10.0" if MODE == "vuln" else "1.10.1")


def page(body, head=""):
    return ('<html><head><title>Gitblit</title><link rel="stylesheet" type="text/css" href="gitblit.css"/>' + head
            + '</head><body>' + body + '<footer class="footer"><p class="pull-right">\n'
            '<a title="gitblit homepage" href="http://gitblit.com/">\n<span>v' + VERSION
            + '</span>\n</a></p></footer></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == DIR + "repositories":
            link = '<a href="summary/demo.git" class="list">demo</a>' if REPOS != "none" else ""
            if REPOS == "empty-first":
                link = '<a href="summary/blank.git" class="list">blank</a>' + link
            return self._send(200, page(link))
        prefix = DIR + "log/demo.git/"
        if REPOS != "none" and self.path.startswith(prefix):
            branch = unquote(self.path[len(prefix):])
            if MODE != "vuln":
                branch = html.escape(branch)
            head = '<link rel="alternate" type="application/rss+xml" title="demo.git (' + branch + ')" />'
            return self._send(200, page("", head))
        if REPOS == "empty-first" and self.path.startswith(DIR + "log/blank.git/"):
            return self._send(200, page("Empty repository"))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
