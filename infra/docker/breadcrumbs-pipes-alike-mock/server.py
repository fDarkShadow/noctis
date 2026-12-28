#!/usr/bin/env python3
"""WordPress plugin mock: one public readme, a home page, and the two anonymous sinks of WP Pipes and SB Breadcrumbs.

WPM_PATH/WPM_BODY  public text file and its content, served under WPM_PREFIX
WPM_HOME           home page content
WPM_SINK           "" (none), "pipes" or "sb"; WPM_MODE "vuln" echoes raw, "patched" escapes
                   "echo": catch-all server that echoes the whole query, without the plugin
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PATH = os.environ.get("WPM_PATH", "")
BODY = os.environ.get("WPM_BODY", "").replace("\\n", "\n")
PREFIX = os.environ.get("WPM_PREFIX", "")
HOME = os.environ.get("WPM_HOME", "").replace("\\n", "\n")
SINK = os.environ.get("WPM_SINK", "")
MODE = os.environ.get("WPM_MODE", "patched")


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
        show = (lambda s: s) if MODE == "vuln" else html.escape
        if SINK == "echo" and url.query:
            self._send(200, "<p>%s</p>" % " ".join(v for vs in query.values() for v in vs))
        elif SINK == "pipes" and url.path == PREFIX + "/wp-admin/admin-ajax.php" and query.get("task") == ["getioaddon"]:
            self._send(200, '{"err":"Unknow addon type [%s ]"}' % show(query.get("type", [""])[0]))
        elif SINK == "sb" and url.path == PREFIX + "/" and "s" in query:
            self._send(200, '<div class="sb-breadcrumbs"><ul><li class="first"><a href="/">Home</a></li><li class="last">'
                       '<span class="current">Search Results for: %s</span></li></ul></div>' % show(query["s"][0]))
        elif PATH and url.path == PREFIX + PATH:
            self._send(200, BODY, "text/plain; charset=UTF-8")
        elif HOME and url.path == PREFIX + "/":
            self._send(200, HOME)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
