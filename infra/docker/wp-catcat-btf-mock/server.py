#!/usr/bin/env python3
"""WordPress mock: Collapsing Categories (CVE-2024-12025) and Beautiful Taxonomy Filters (CVE-2024-12270).

WPL_PRODUCT=catcat|btf|other, WPL_MODE=vuln|patched, WPL_PROOF=off disables the injectable path
(the vulnerable release is then only announced by its readme).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WPL_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WPL_PRODUCT", "catcat")
PROOF = os.environ.get("WPL_PROOF", "on") != "off"
NONCE = "a4a9ba5356"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if PRODUCT == "catcat":
            if url.path == "/wp-content/plugins/collapsing-categories/readme.txt":
                v = "3.0.8" if VULN else "3.0.9"
                return self._send(200, f"=== Collapsing Categories ===\nStable tag: {v}\n", "text/plain")
            if query.get("rest_route") == ["/collapsing-categories/v1/get"]:
                if not (VULN and PROOF):
                    return self._send(404, '{"code":"rest_no_route"}', "application/json")
                tax = query.get("taxonomy", [""])[0]
                rows = ""
                if "UNION SELECT 1,CONCAT(0x4e4f43544953,1337*3)" in tax and query.get("debug") == ["1"]:
                    rows = "POST QUERY RESULTS\n            [slug] => NOCTIS4011\n"
                return self._send(200, "<li style='display:none' >" + rows + "</li>[\"\",[],[]]", "application/json")
        if PRODUCT == "btf":
            if url.path == "/wp-content/plugins/beautiful-taxonomy-filters/README.txt":
                top = "2.4.3" if VULN else "2.4.4"
                return self._send(200, f"=== Beautiful taxonomy filters ===\nStable tag: 2.4.4\n\n== Changelog ==\n\n= {top} =\n", "text/plain")
            if url.path == "/":
                return self._send(200, '<a href="/books/">Books</a>')
            if url.path == "/books/":
                return self._send(200, '<form><input type="hidden" name="post_type" value="book" />'
                                  '<select data-taxonomy="genre" data-options="{}" data-nonce="%s" name="select-genre"></select></form>' % NONCE)
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1"))
        if PRODUCT != "btf" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found", "text/plain")
        if form.get("action") != ["update_filters_callback"] or form.get("nonce") != [NONCE]:
            return self._send(200, "What do you think you're doing son?")
        term = form.get("selects[0][term]", [""])[0]
        found = '{"genre":[{"term_count":"1","term_id":"4","term_name":"Novel","term_slug":"novel","taxonomy":"genre"}]}'
        if VULN and PROOF:
            return self._send(200, "[]" if term.endswith("(1=2") else found)
        # 2.4.4 casts the term with absint: the condition is ignored.
        self._send(200, "[]")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
