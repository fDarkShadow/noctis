#!/usr/bin/env python3
"""WordPress mock for two reflected-XSS plugin feeds.

XSSLAB_APP     GALLERY (Ultimate Video Gallery css/style.php) or REACTIONS
               (Post And Page Reactions admin-ajax.php action)
XSSLAB_MODE    vuln (parameter echoed raw), patched (parameter HTML-escaped) or
               echo (a catch-all that returns the raw parameters without the plugin's markup)
XSSLAB_README  body of the plugin's readme.txt
XSSLAB_PREFIX  optional directory WordPress lives under
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

APP = os.environ.get("XSSLAB_APP", "GALLERY")
MODE = os.environ.get("XSSLAB_MODE", "patched")
README = os.environ.get("XSSLAB_README", "")
PREFIX = os.environ.get("XSSLAB_PREFIX", "")
SLUG = "ultimate-gallery" if APP == "GALLERY" else "post-and-page-reactions"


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
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if MODE == "echo":
            return self._send(200, "<p>Not found: " + unquote(self.path) + "</p>")
        clean = (lambda s: s) if MODE == "vuln" else (lambda s: html.escape(s, quote=True))
        if url.path == f"{PREFIX}/wp-content/plugins/{SLUG}/readme.txt":
            return self._send(200, README, "text/plain")
        if APP == "GALLERY" and url.path == f"{PREFIX}/wp-content/plugins/{SLUG}/css/style.php":
            site = clean(query.get("urlcss", ""))
            return self._send(200, ".varsultimate {\n}\n.shadow {\n background-image:url('"
                              f"{site}/wp-content/plugins/ultimate-pro/images/shadow.png');\n}}\n")
        if (APP == "REACTIONS" and url.path == f"{PREFIX}/wp-admin/admin-ajax.php"
                and query.get("action") == "ai_get_activity_reactions_list_post"):
            # WordPress slashes quotes in the request; the plugin then JSON-encodes its HTML.
            raw = query.get("activity_id", "").replace("'", "\\'")
            markup = f"<div class='ai_recent_reactions_list'><a id='{clean(raw)}' class='ai_guest_data'></a></div>"
            return self._send(200, json.dumps({"html": markup}).replace("/", "\\/"))
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
