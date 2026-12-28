#!/usr/bin/env python3
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: affected releases, plugins running; patched: fixed releases that escape; subdir: affected,
# installed under /blog; other: other products in the same folders; echo: any page writes every query
# value back; inactive: affected files on disk, plugins not running; unconfigured: plugins running
# without the settings they need to print anything; local_fix: affected versions whose code escapes.
MODE = os.environ.get("LOT6210_MODE", "patched")
FIXED = MODE == "patched"
PLUGINS = "/wp-content/plugins/"
HOME = ('<html><head><link rel="stylesheet" href="/wp-includes/css/dist/block-library/style.min.css">'
        '</head><body>Home</body></html>')


def readme(slug):
    if slug == "time-sheets":
        newest = "2.1.4" if FIXED else "2.1.3"
        return ("=== Time Sheets ===\nContributors: mrdenny\nStable tag: trunk\n\n== Changelog ==\n"
                "= %s =\n* Update.\n\n= 2.1.2 =\n* Update.\n" % newest)
    if slug == "duoshuo":
        newest = "1.3 (2026-01-01)" if FIXED else "1.2 (2015-11-23)"
        return ("\ufeff=== 多说社会化评论框 ===\r\nContributors: shen2\r\nStable tag: 1.0\r\n\r\n"
                "== Changelog ==\r\n= %s =\r\n* 修正\r\n\r\n= 1.1 (2013-8-28) =\r\n* 新增\r\n" % newest)
    if slug == "wp-voting":
        return "=== WP Voting ===\nContributors: tristanmin\nStable tag: %s\n" % ("1.9" if FIXED else "1.8")
    if slug == "soundst-seo-search":
        return "=== SoundSt SEO Search ===\nStable tag: %s\n" % ("1.2.4" if FIXED else "1.2.3")
    newest = "= 2.0.4 =\n * Update.\n\n" if FIXED else ""
    # The real readme's Stable tag is not the plugin version and its changelog ascends.
    return ("=== WP-jScrollPane ===\nContributors: cornfeed\nStable tag: 3.3.1\n\n== Changelog ==\n\n"
            "= 0.8 =\n\n * Editing\n\n= 2.0.2 =\n * Fixed\n\n= 2.0.3 =\n * Add readme\n\n" + newest)


SLUGS = ("time-sheets", "duoshuo", "wp-voting", "soundst-seo-search", "wp-jscrollpane")


def magic_quotes(value):
    return value.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')


def login(query):
    token = query.get("duoshuo_access_token")
    box = ""
    if token and MODE not in ("unconfigured", "inactive"):
        # wp-login.php runs after WordPress added its magic quotes.
        value = magic_quotes(token[0])
        if FIXED or MODE == "local_fix":
            value = escape(value)
        box = ('<label><input type="checkbox" name="duoshuo_access_token" value="%s" checked="checked" /> '
               '注册后和多说帐号绑定</label>' % value)
    return '<html><body>\n<form name="loginform" id="loginform">\n%s\n</form>\n</body></html>' % box


def search(query):
    # The plugin answers while it is loaded, before magic quotes.
    value = query["ss_seo_keyword"][0]
    if FIXED or MODE == "local_fix":
        value = escape(value)
    return ('<div id="ss_search_wrap"><p style="color:red">No results were found for <strong>%s</strong></p></div>'
            % value)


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
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        if MODE == "echo":
            return self._send(200, "".join(v for values in query.values() for v in values))
        if MODE == "subdir":
            if not path.startswith("/blog/"):
                return self._send(404, "Not found")
            path = path[len("/blog"):]
        if MODE == "other":
            if path.startswith(PLUGINS) and path.lower().endswith("/readme.txt"):
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n\n== Changelog ==\n\n= 1.0 =\n", "text/plain")
            return self._send(404, "Not found")
        if path == "/wp-login.php":
            return self._send(200, login(query))
        if path == "/":
            if "ss_seo_keyword" in query and MODE not in ("inactive", "unconfigured"):
                return self._send(200, search(query))
            return self._send(200, HOME)
        if path.startswith(PLUGINS):
            parts = path[len(PLUGINS):].split("/")
            if len(parts) == 2 and parts[0] in SLUGS and parts[1] == "readme.txt":
                return self._send(200, readme(parts[0]), "text/plain; charset=UTF-8")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
