#!/usr/bin/env python3
"""WordPress mock for five closed plugins (CVE-2025-23718/23719/23721/23722/23723).

WFR_MODE: vuln | patched | other | echo (every reply echoes the query raw, never the plugins).
WFR_PRODUCT picks the plugin; PLESTAR_FORM=above hides the Return to Search link;
PLESTAR_THEME=block curls the closing quote as wptexturize does; PLESTAR_PAGE=search
publishes only a [plestardirectory-search] page;
WFR_SUBDIR serves WordPress under that directory.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("WFR_MODE", "patched")
PRODUCT = os.environ.get("WFR_PRODUCT", "")
SUBDIR = os.environ.get("WFR_SUBDIR", "")
FORM = os.environ.get("PLESTAR_FORM", "none")
THEME = os.environ.get("PLESTAR_THEME", "classic")
PAGE = os.environ.get("PLESTAR_PAGE", "main")

# product -> (slug, readme name, title, vulnerable version, fixed version)
PLUGINS = {
    "mancx": ("mancx-askme-widget", "readme.txt", "Mancx AskMe Widget", "0.3", "0.4"),
    "mobigate": ("mobigatevn", "readme.txt", "Mobigate", "1.0.3", "1.0.4"),
    "ryebread": ("mind3dom-ryebread-widgets", "readme.txt", "Mind3doM RyeBread Widgets", "1.0", "1.1"),
    "plestar": ("plestar-directory-listing", "README.TXT", "Plestar Directory Listing", "1.0", "1.1"),
}


def readme(title, version, product):
    head = "=== %s ===\nContributors: someone\n" % title
    if product == "mancx":
        # The real package says "Stable tag: trunk": the version is only in the changelog.
        return head + "Stable tag: trunk\n\n== Changelog ==\n\n= 0.1 =\nFirst.\n\n= %s =\nLast.\n" % version
    tag = "Stable Tag" if product == "ryebread" else "Stable tag"
    return head + "%s: %s\n" % (tag, version)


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
        url = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, "<html><a href=\"%s\">%s</a></html>" % (unquote(url.query), unquote(self.path)))
        path = url.path
        if SUBDIR:
            if not path.startswith(SUBDIR + "/"):
                return self._send(404, "Not found")
            path = path[len(SUBDIR):]
        query = parse_qs(url.query, keep_blank_values=True)
        arg = lambda name: query.get(name, [""])[0]
        if MODE == "other":
            if path.endswith(("readme.txt", "README.TXT")):
                return self._send(200, "=== Akismet Anti-spam ===\nStable tag: 0.1\n", "text/plain")
            return self._send(200, "<html><body>WordPress</body></html>")
        esc = (lambda s: s) if MODE == "vuln" else (lambda s: html.escape(s, quote=True))

        if PRODUCT == "zhina" and path == "/wp-content/plugins/zhina-twitter-widget/phoenix_search.php":
            if "id" not in query:
                return self._send(200, "sb")
            return self._send(200, "function twitterCallback2(twitters) {\n"
                              "\t$(\"#%s\").append(\"<ul>\"+statusHTML.join('')+\"</ul>\");\n}\n" % esc(arg("id")))

        if PRODUCT == "plestar" and path == "/":
            if "rest_route" in query:
                found = arg("search") == ("[plestardirectory]" if PAGE == "main" else "[plestardirectory-search")
                return self._send(200, '[{"id":7}]' if found else "[]", "application/json")
            if arg("page_id") == "7" and "kw" in query:
                link = ""
                if FORM == "none":
                    # WordPress magic quotes add a backslash, which does not close anything in HTML.
                    ret = arg("return_url").replace('"', '\\"')
                    if MODE != "vuln":
                        # esc_url() drops quotes and angle brackets and prefixes a scheme.
                        ret = "http://" + "".join(c for c in ret if c not in '\\"<>')
                    link = '<p><a href="%s">Return to Search</a>.</p>' % ret
                    if THEME == "block":
                        link = link.replace('">Return', '&#8220;>Return')
                return self._send(200, '<div id="pdl-search-page" class="pdl-search-page plestardirectory">\n'
                                  "<p>No listings found.</p>\n%s\n</div>" % link)

        if PRODUCT in PLUGINS:
            slug, name, title, old, new = PLUGINS[PRODUCT]
            if path == "/wp-content/plugins/%s/%s" % (slug, name):
                return self._send(200, readme(title, old if MODE == "vuln" else new, PRODUCT), "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
