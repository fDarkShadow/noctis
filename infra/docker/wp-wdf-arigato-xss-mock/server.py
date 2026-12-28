#!/usr/bin/env python3
"""WordPress mock for two reflected XSS (CVE-2025-39567 Web Directory Free, CVE-2025-39594 Arigato).

XSS_PRODUCT picks the plugin (wdf | arigato). XSS_MODE: vuln | patched | other | echo (every reply
echoes the query raw, never the plugins). XSS_PAGE=none hides the vulnerable endpoint's trigger
(wdf: the ajax action is not registered; arigato: no unsubscribe page is published, yet the query
would still be reflected, so a probe sent anyway is caught). XSS_SUBDIR serves WordPress there.
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("XSS_MODE", "patched")
PRODUCT = os.environ.get("XSS_PRODUCT", "")
SUBDIR = os.environ.get("XSS_SUBDIR", "")
PAGE = os.environ.get("XSS_PAGE", "main")

# product -> (slug, readme title, Stable tag when vulnerable, when patched)
# Arigato 2.7.2.4 ships "Stable tag: 2.7.2".
PLUGINS = {
    "wdf": ("web-directory-free", "Web Directory Free", "1.7.8", "1.7.9"),
    "arigato": ("bft-autoresponder", "Arigato Autoresponder and Newsletter", "2.7.2", "2.7.2.5"),
}

FORM = '<form method="post" class="bft" action="?bft=bft_unsubscribe">\n</form>'


def strip_tags(value):
    return re.sub(r"<[^>]*>", "", value)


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
            if "rest_route" in url.query:
                return self._send(200, '[{"id":7,"content":{"rendered":"?bft=bft_unsubscribe"}}]', "application/json")
            return self._send(200, "<html><a href=\"%s\">%s</a></html>" % (unquote(url.query), unquote(self.path)))
        path = url.path
        if SUBDIR:
            if not path.startswith(SUBDIR + "/"):
                return self._send(404, "Not found")
            path = path[len(SUBDIR):]
        query = dict(parse_qsl(url.query, keep_blank_values=True))
        if MODE == "other":
            if path.endswith("readme.txt"):
                return self._send(200, "=== Akismet Anti-spam ===\nStable tag: 0.1\n", "text/plain")
            return self._send(200, "<html><body>WordPress</body></html>")
        slug, title, old, new = PLUGINS[PRODUCT]
        if path == "/wp-content/plugins/%s/readme.txt" % slug:
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, old if MODE == "vuln" else new), "text/plain")
        if PRODUCT == "wdf" and path == "/wp-admin/admin-ajax.php" and PAGE != "none":
            if query.get("action") == "wcsearch_get_tax_options" and query.get("tax"):
                if MODE != "vuln":
                    return self._send(200, "[]")
                name = strip_tags(query.get("field_name", ""))
                cls = strip_tags(query.get("field_class", ""))
                return self._send(200, json.dumps({"html": '<select name="%s[]" class="%s wcsearch-search-model-tax-terms wcsearch-search-model-options-input" multiple="multiple"><select>' % (name, cls)}, separators=(",", ":")).replace("/", "\\/"))
            return self._send(400, "0")
        if PRODUCT == "arigato":
            if path == "/" and "rest_route" in query:
                found = PAGE != "none" and query.get("search") == "[bft-unsubscribe]"
                return self._send(200, json.dumps([{"id": 7, "content": {"rendered": FORM}}]).replace("/", "\\/") if found else "[]", "application/json")
            if path == "/" and query.pop("bft", "") == "bft_unsubscribe":
                # WordPress magic quotes add a backslash, which does not close anything in HTML.
                if MODE == "vuln":
                    clean = lambda s: s.replace("'", "\\'")
                else:
                    clean = lambda s: strip_tags(s).replace("'", "\\'")
                extra = "".join("&%s=%s" % (k, clean(v)) for k, v in query.items())
                return self._send(200, "<meta http-equiv='refresh' content='0;url=http://%s%s/?page_id=7%s&email' />" % (self.headers.get("Host", ""), SUBDIR, extra))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
