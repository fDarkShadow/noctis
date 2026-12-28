#!/usr/bin/env python3
"""WordPress mock for lot 6054: Taobaoke AJAX action, Order Search form and plugin readme.txt files."""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
# "": the real product; "other": another product at the same path; "catchall": one page for every path, echoing the
# decoded request; "nopage": order search installed but no public page holds its form; "escaped": the affected release
# is installed but the form page escapes the value
VARIANT = os.environ.get("MOCK_VARIANT", "")

# title, header lines, description, vulnerable release, hypothetical fixed release
READMES = {
    "vstemplate-creator": ("VSTEMPLATE Creator", "Stable tag: %s",
                           "Enables you to create template without the need of FTP.", "2.0.2", "2.0.3"),
    "google-transliteration": ("Plugin Name", 'Contributors: moallemi\nStable tag: "trunk"',
                               "Google Transliteration support for WordPress and BuddyPress", "1.7.2", "1.7.3"),
    "quizzin": ("Quizzin", "Stable tag: %s", "Quizzin lets you add quizzes to your blog.", "1.01.4", "1.01.5"),
    # Every real release declares "Stable tag: 4.3"; the changelog is all that moves.
    "woocommerce-order-searching": ("Plugin Name", "Stable tag: 4.3",
                                    "WooCommerce Order Search allows to search orders in WooCommerce.", "1.0.2", "1.1.1"),
}
FORM_PAGE = "/order-search/"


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
        if VARIANT == "catchall":
            return self._send(200, "<html><body>You asked for %s</body></html>" % unquote(self.path))
        if PRODUCT == "taobaoke":
            if url.path != "/wp-admin/admin-ajax.php" or query.get("action") != ["TBK_api"] or VARIANT == "other" or not query.get("request"):
                return self._send(400, "0")
            callback = query.get("callback", [""])[0]
            if not VULN_MODE:
                callback = html.escape(callback)
            return self._send(200, "%s(null)" % callback)
        if PRODUCT == "woocommerce-order-searching" and VARIANT in ("", "escaped"):
            if query.get("rest_route") == ["/wp/v2/pages"]:
                link = "http://%s%s" % (self.headers.get("Host", "localhost"), FORM_PAGE)
                # WordPress escapes the slashes in its JSON
                return self._send(200, json.dumps([{"link": link}], separators=(",", ":")).replace("/", "\\/"), "application/json")
            if url.path == FORM_PAGE:
                value = query.get("search_value", [""])[0].replace('"', '\\"')
                if not VULN_MODE or VARIANT == "escaped":
                    value = html.escape(value)
                return self._send(200, '<form id="order_search_form" action="" >\n'
                                       '<input type="hidden" name="search_value" value="%s" /></form>' % value)
        title, head, about, vuln, fixed = READMES[PRODUCT]
        version = vuln if VULN_MODE else fixed
        if url.path != "/wp-content/plugins/%s/readme.txt" % PRODUCT:
            return self._send(404, "Not found")
        head = head.replace("%s", version)
        # the real Order Search readme indents its changelog headings
        heading = ("\t= %s - 01/01/2016 =\n\t\t* Release" if PRODUCT == "woocommerce-order-searching" else "= %s =\n* Release") % version
        if VARIANT == "other":
            title, head, about = "Some Other Plugin", "Stable tag: %s" % version, "Does something else."
        return self._send(200, "=== %s ===\n%s\n\n%s\n\n== Changelog ==\n\n%s\n"
                          % (title, head, about, heading), "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
