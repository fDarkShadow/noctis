#!/usr/bin/env python3
"""Mock for CVE-2018-17207 — WordPress Duplicator leftover installer.

The site is a WordPress install in /blog/ whose Duplicator migration left
/blog/installer-backup.php behind (the file Synacktiv's exploit targets).
The installer renders its step-1 page (header with the installer version and
the archive panel with "Plugin Version:" / "Deployment Path:") on GET and on
POST action_step=1, like the legacy single-file Duplicator installer.

VULN mode:    the leftover installer reports version 1.2.40 (< 1.2.42).
PATCHED mode: the leftover installer reports version 1.2.42 (fixed release),
              so the feed must not report it.

Step 3 (action_ajax=3, the wp-config.php write) is deliberately not
implemented: the feed never sends it.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("DUPLICATOR_MODE", "patched") == "vuln"
VERSION = "1.2.40" if VULN_MODE else "1.2.42"
INSTALLER = "/blog/installer-backup.php"

PAGE = """<!DOCTYPE html>
<html>
<head>
\t<meta name="robots" content="noindex,nofollow">
\t<title>Duplicator</title>
\t<link rel="stylesheet" href="assets/css/style.css" type="text/css" media="all" />
</head>
<body>
<div id="content">
<table cellspacing="0" class="dupx-header">
\t<tr>
\t\t<td style="width:100%;">
\t\t\t<div style="font-size:26px; padding:7px 0 7px 0">
\t\t\t\tDuplicator - Installer
\t\t\t</div>
\t\t</td>
\t\t<td class="dupx-header-version">
\t\t\tversion: {v}<br/>
\t\t\t&raquo; <a href="?help=1" target="_blank">help</a>
\t\t</td>
\t</tr>
</table>
<form id="s1-input-form" method="post" class="content-form">
<input type="hidden" name="action_step" value="1" />
<div class="hdr-main">Step <span class="step">1</span> of 4: Deployment</div>
<div class="hdr-sub1">Archive</div>
<div class="s1-archive-panel">
\t<table class="s1-archive-locked">
\t\t<tr><td><label>Name:</label></td><td>20181002_mysite_5bb3c1a2e5_20181002104512_archive.zip</td></tr>
\t\t<tr><td><label>Plugin Version:</label></td><td>{v}</td></tr>
\t\t<tr><td><label>Deployment Path:</label></td><td>/var/www/html/blog</td></tr>
\t</table>
</div>
<div class="footer-buttons"><input id="s1-deploy-btn" type="button" value=" Next " /></div>
</form>
</div>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self):
        path = self.path.split("?", 1)[0]
        if path == INSTALLER:
            self._send(200, PAGE.format(v=VERSION), "text/html; charset=UTF-8")
        elif path in ("/", "/blog/"):
            self._send(200, "<html><head><title>My Blog</title></head>"
                            "<body>Just another WordPress site</body></html>",
                       "text/html; charset=UTF-8")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>",
                       "text/html; charset=UTF-8")

    def do_GET(self):
        self._route()

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        self._route()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
