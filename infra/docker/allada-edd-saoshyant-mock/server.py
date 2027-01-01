#!/usr/bin/env python3
"""WordPress mock for five plugins (Allada, Easy Digital Downloads, Saoshyant, iNET Webkit, CF7 Google Sheets).

WPL_APP     allada (CVE-2025-22363), edd (CVE-2025-2252), saoshyant (CVE-2025-22560), inet (CVE-2025-22629),
            cf7 (CVE-2025-22686)
WPL_MODE    vuln | patched | other, plus noproof (affected readme, the active probe gets nothing) and
            catchall (edd, cf7: fixed readme, every AJAX request gets the text the probe looks for),
            backport (edd: affected readme, fixed handler)
WPL_PREFIX  sub-directory WordPress is installed in, e.g. /blog
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

APP = os.environ.get("WPL_APP", "")
MODE = os.environ.get("WPL_MODE", "patched")
PREFIX = os.environ.get("WPL_PREFIX", "")
DENIED = "You do not have sufficient permissions to access this page."
TITLE = "Mock ebook"

# app: slug, readme file, readme title, affected release, later release
PLUGINS = {
    "allada": ("allada-tshirt-designer-for-woocommerce", "README.txt", "Allada T-shirt Designer for Woocommerce", "1.1", "1.2"),
    "edd": ("easy-digital-downloads", "readme.txt", "Easy Digital Downloads", "3.3.6.1", "3.3.7"),
    "saoshyant": ("saoshyant-page-builder", "readme.txt", "Saoshyant Page Builder", "1.7", "3.9"),
    "inet": ("inet-webkit", "readme.txt", "iNET Webkit", "1.2.2", "1.2.3"),
    "cf7": ("cf7-google-sheets-connector", "readme.txt", "CF7 Google Sheets Connector", "5.0.17", "5.0.18"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(errors="replace")) if length else {}
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        slug, readme, name, affected, later = PLUGINS[APP]
        if MODE == "other":
            if path.endswith("/readme.txt") or path.endswith("/README.txt"):
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n", "text/plain")
            return self._send(200, "<html><body>Welcome</body></html>")
        if path == "/wp-content/plugins/%s/%s" % (slug, readme):
            version = affected if MODE in ("vuln", "noproof", "backport") else later
            return self._send(200, "=== %s ===\nContributors: noctis\nStable tag: %s\n\n== Changelog ==\n\n"
                                   "= %s =\n* Release.\n" % (name, version, version), "text/plain")
        if path == "/" and query.get("rest_route") == ["/wp/v2/edd-downloads"] and APP == "edd":
            if MODE == "noproof":
                return self._send(404, '{"code":"rest_no_route"}', "application/json")
            return self._send(200, '[{"id":7}]', "application/json")
        if path == "/wp-admin/admin-ajax.php":
            return getattr(self, "_" + APP)(query, form)
        return self._send(404, "Not found")

    def _none(self, query, form):
        self._send(400, "0")

    _allada = _inet = _none

    def _edd(self, query, form):
        if MODE == "catchall":
            return self._send(200, "okok")
        if form.get("action") != ["edd_get_download_title"] or MODE == "noproof":
            return self._send(400, "0")
        value = form.get("download_id", [""])[0]
        if MODE == "vuln":
            # the unfixed handler casts the identifier and prints the title twice
            found = value.split(".")[0] == "7"
            return self._send(200, TITLE + TITLE if found else "fail")
        return self._send(200, TITLE if value == "7" else "fail")

    def _saoshyant(self, query, form):
        if MODE != "vuln" or form.get("action") != ["sao_template_options"]:
            return self._send(400, "0")
        row = form.get("id", [""])[0]
        name = form.get("name", [""])[0]
        self._send(200, '<div class="sao_model  sao_active sao_model_template  " data-row="%s">'
                        '<div class="sao_model_middle"><div class="sao_model_title"><h3>Add %s Template</h3></div>'
                        '<ul class="sao_model_content"></ul></div></div>' % (row, name))

    def _cf7(self, query, form):
        tab = query.get("tab") == ["system-status"] and query.get("page") == ["wpcf7-google-sheet-config"]
        if MODE == "catchall" or (MODE == "vuln" and tab):
            return self._send(200, DENIED)
        self._send(400, "0")

    do_GET = do_POST = _handle


if __name__ == "__main__":
    serve(Handler, HTTPServer)
