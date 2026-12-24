#!/usr/bin/env python3
"""Mock for the Likes and Dislikes plugin, ScriptCase Production Environment and wivia 5 feeds (MOCK_PRODUCT).

MOCK_MODE: vuln | patched | other (another product) | catchall (same page everywhere)
           | blocked (likes: AJAX refused, readme only).
MOCK_PREFIX mounts the product under a sub-directory.
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "likes")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
# ScriptCase Production Environment module version (and build) printed in the footer
SC_VERSION = os.environ.get("SC_VERSION", "1.0.003 Build: 2" if MODE == "vuln" else "1.0.007 Build: 2")

SC_PAGE = """<!DOCTYPE html><html><head><title>&lt;ScriptCase&gt; :: Production Environment</title>
<meta name="generator" content="ScriptCase"/></head><body><form name="form_prod" class="ui form">
<input type="password" name="field_pass" autocomplete="off"/>
<div id="footer_info"><div class="copyright-prod">1997 - 2025 NetMake.</div><div class="spacer"></div>
<div class="version-prod">
            Version: %s        </div></div></form></body></html>"""

WIVIA_PAGE = """<!DOCTYPE html><html><head><title>wivia</title></head><body><header>wivia</header>
<h2>\u53f8\u4f1a\u8005\u30fb\u5148\u751f\u3068\u3057\u3066\u30ed\u30b0\u30a4\u30f3</h2><input type="password" name="moderator">
%s</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _route(self):
        path = urlsplit(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace")) if length else {}
        if MODE == "catchall":
            return self._send(200, '<html>Likes and Dislikes ScriptCase wivia version-prod {"like":"0","dislike":"0"}</html>')
        if PREFIX:
            if not path.startswith(PREFIX + "/"):
                return self._send(404, "Not found")
            path = path[len(PREFIX):]
        if MODE == "other":
            return self._send(200 if path == "/" else 404, '<html><body>Another site <input type="password"></body></html>')

        if PRODUCT == "likes":
            if path == "/wp-content/plugins/inprosysmedia-likes-dislikes-post/readme.txt":
                version = "1.0.1" if MODE == "patched" else "1.0.0"
                return self._send(200, f"=== inprosysmedia-likes-dislikes-post ===\nStable tag: {version}\n", "text/plain")
            if path == "/wp-admin/admin-ajax.php" and self.command == "POST":
                if MODE == "blocked":
                    return self._send(403, "Forbidden")
                post = form.get("post", [""])[0]
                m = re.search(r"UNION SELECT (\d+)\*(\d+)", post)
                if MODE == "vuln" and m:
                    n = str(int(m.group(1)) * int(m.group(2)))
                else:
                    n = "0"
                return self._send(200, json.dumps({"like": n, "dislike": n}, separators=(",", ":")))

        if PRODUCT == "scriptcase" and path in ("/prod/lib/php/", "/scriptcase/prod/lib/php/"):
            return self._send(200, SC_PAGE % SC_VERSION)

        if PRODUCT == "wivia" and path == "/":
            # a wivia 3/4 (the "patched" host: not affected) has no WebSlides box
            return self._send(200, WIVIA_PAGE % ("<h2>WebSlides</h2>" if MODE == "vuln" else ""))

        if path == "/":
            return self._send(200, "<html><body>Home</body></html>")
        return self._send(404, "Not found")

    do_GET = do_POST = _route


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
