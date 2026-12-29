#!/usr/bin/env python3
"""WordPress mock for the SureRank (CVE-2025-62059) and WPMobile.App (CVE-2025-62074) reflected XSS tests.

SRW_APP  surerank | wpmobile
SRW_MODE vuln     the input comes back unescaped
         patched  fixed release: the input comes back escaped
         escaped  affected version in the readme, but the input comes back escaped (surerank)
         closed   registration closed, no form: only the asset version shows the release (wpmobile)
         minified the comments are stripped, the input comes back unescaped (surerank)
  inactive plugin installed but not active: only its readme is served
         other    another application reflects the input, no plugin
"""
import html
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

APP = os.environ.get("SRW_APP", "surerank")
MODE = os.environ.get("SRW_MODE", "patched")
PATCHED = MODE == "patched"

SURERANK_README = """## SureRank SEO - Smart Assistant with Meta Tags ##
Contributors: brainstormforce
Stable tag: %s
""" % ("1.4.0" if PATCHED else "1.3.2")

WPMOBILE_README = """=== WPMobile.App - Android and iOS App Builder ===
Contributors: amauric
Stable tag: trunk

== Changelog ==

= %s =
* Release.
""" % ("11.72" if PATCHED else "11.71")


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

    def _page(self, head, content=""):
        self._send(200, "<!DOCTYPE html>\n<html><head>\n%s\n"
                   "<link rel='stylesheet' href='/wp-content/themes/twentytwentyfive/style.css?ver=1.3' />\n"
                   "</head><body>%s</body></html>\n" % (head, content))

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/surerank/readme.txt" and APP == "surerank" and MODE != "other":
            return self._send(200, SURERANK_README, "text/plain")
        if url.path == "/wp-content/plugins/wpappninja/readme.txt" and APP == "wpmobile" and MODE not in ("other", "closed"):
            return self._send(200, WPMOBILE_README, "text/plain")
        if url.path != "/":
            return self._send(404, "Not found", "text/plain")
        query = parse_qs(url.query)
        if APP == "surerank" and "s" in query:
            words = query["s"][0]
            raw = MODE in ("vuln", "other", "minified")
            title = "<title>Search Results for: %s - Lab</title>" % (words if raw else html.escape(words))
            meta = "" if MODE in ("inactive", "other") else "<!-- SureRank Meta Data -->\n<!-- /SureRank Meta Data -->\n"
            if MODE == "minified":
                meta = '<script type="application/ld+json" id="surerank-schema">{}</script>\n'
            return self._page(meta + title)
        self._page("<title>Lab</title>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        query = parse_qs(urlsplit(self.path).query)
        if APP != "wpmobile" or query.get("wpapp_shortcode") != ["wpapp_login"] or self.headers.get("X-WPAPPNINJA") != "1":
            return self.do_GET()
        name = form.get("uname", [""])[0]
        value = name.replace('"', '\\"') if MODE in ("vuln", "other") else html.escape(name)
        field = '<input type="text" name="uname" class="input" value="%s" size="20">' % value
        if MODE == "other":
            return self._page("<title>Sign up</title>", field)
        if MODE == "inactive":
            return self._page("<title>Lab</title>")
        asset = "<link rel='stylesheet' href='/wp-content/plugins/wpappninja/themes/wpappninja-full/style.css?ver=%s' />" % (
            "11.72" if PATCHED else "11.71")
        self._page("<title>Login</title>\n" + asset, "" if MODE == "closed" else field)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
