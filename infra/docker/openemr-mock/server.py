#!/usr/bin/env python3
# Mock for CVE-2018-1000020 — OpenEMR CKEditor _posteddata.php reflected XSS.
#
# OpenEMR 5.0.0 ships library/custom_template/ckeditor/_samples/assets/
# _posteddata.php (CKEditor 3.x sample), which prints each POST field as
#   <th style="vertical-align: top"><?php echo $sForm?></th>
#   <td><pre class="samples"><?php echo htmlspecialchars($value)?></pre></td>
# so the field NAME is echoed raw. The 5.0.0 patch releases (rel-500) keep the
# file but call exit() right after the DOCTYPE line; 5.0.1 removed the sample
# directory (404).
#
# OPENEMR_MODE
#   vuln    : 5.0.0 behaviour (field name echoed raw).
#   patched : sample page removed — 404 (5.0.1 and later).
#   exit    : 5.0.0 patch 2 behaviour — 200 with only the DOCTYPE line.
#   echo    : a honeypot / debug page that answers EVERY request 200 with the raw
#             request inside <pre> — the feed must not report it.
#   escaped : the page exists but escapes the field name too (htmlspecialchars)
#             — the feed must not report it.
# OPENEMR_DIR
#   install path, default "/openemr" (so the feed's dir loop is exercised);
#   every other path answers 404.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, unquote_plus

from mocklib import serve

MODE = os.environ.get("OPENEMR_MODE", "patched")
DIR = os.environ.get("OPENEMR_DIR", "/openemr")
SAMPLE = DIR + "/library/custom_template/ckeditor/_samples/assets/_posteddata.php"

HEAD = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
\t<title>Sample &mdash; CKEditor</title>
\t<meta http-equiv="content-type" content="text/html; charset=utf-8" />
\t<link type="text/css" rel="stylesheet" href="sample.css" />
</head>
<body>
\t<h1 class="samples">
\t\tCKEditor &mdash; Posted Data
\t</h1>
\t<table border="1" cellspacing="0" id="outputSample">
\t\t<colgroup><col width="100" /></colgroup>
\t\t<thead>
\t\t\t<tr>
\t\t\t\t<th>Field&nbsp;Name</th>
\t\t\t\t<th>Value</th>
\t\t\t</tr>
\t\t</thead>
"""
FOOT = """\t</table>
\t<div id="footer">
\t\t<hr />
\t\t<p>
\t\t\tCKEditor - The text editor for the Internet - <a class="samples" href="http://ckeditor.com/">http://ckeditor.com</a>
\t\t</p>
\t</div>
</body>
</html>
"""


def echo_page(h):
    """Raw-request echo (debug page / honeypot): request line, headers and body
    inside <pre>, plus the percent-decoded text, for EVERY path and method."""
    n = int(h.headers.get("Content-Length") or 0)
    body = h.rfile.read(n).decode("latin-1") if n else ""
    raw = h.requestline + "\r\n" + str(h.headers) + "\r\n" + body
    out = ("<html><body><pre>" + raw + "</pre>\n" + unquote_plus(unquote(raw)) + "\n</body></html>").encode("latin-1", "replace")
    h.send_response(200)
    h.send_header("Content-Type", "text/html")
    h.send_header("Content-Length", str(len(out)))
    h.end_headers()
    h.wfile.write(out)


def php_key(k):
    # PHP turns " " and "." in form field names into "_".
    return k.replace(" ", "_").replace(".", "_")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, fields):
        rows = ""
        for k, v in fields:
            name = html.escape(k) if MODE == "escaped" else k
            rows += (
                '\t\t<tr>\n'
                '\t\t\t<th style="vertical-align: top">%s</th>\n'
                '\t\t\t<td><pre class="samples">%s</pre></td>\n'
                '\t\t</tr>\n' % (name, html.escape(v))
            )
        self._send(200, HEAD + rows + FOOT)

    def _exit_page(self):
        self._send(200, HEAD.split("\n", 1)[0] + "\n")

    def do_GET(self):
        if MODE == "echo":
            echo_page(self)
            return
        path = self.path.split("?", 1)[0]
        if MODE == "patched" or path != SAMPLE:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        if MODE == "exit":
            self._exit_page()
            return
        self._page([])

    def do_POST(self):
        if MODE == "echo":
            echo_page(self)
            return
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("latin-1") if length else ""
        if MODE == "patched" or path != SAMPLE:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        if MODE == "exit":
            self._exit_page()
            return
        fields = [(php_key(k), v) for k, v in parse_qsl(raw, keep_blank_values=True)]
        self._page(fields)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
