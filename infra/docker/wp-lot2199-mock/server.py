#!/usr/bin/env python3
"""WordPress AJAX and page behaviour of four plugins; MOCK_APP picks the plugin."""
import base64
import os
import re
import zlib
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

VULN = os.environ.get("WP_LOT2199_MODE", "patched") == "vuln"
APP = os.environ.get("MOCK_APP", "other")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
LISTING = '<section class="clinic-section doctors-page-section"><input class="docpro-filter"></section>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if APP == "catchall":
            return self._send(200, LISTING + PASSWD if url.query else LISTING)
        if APP == "docpro_readme" and url.path == "/wp-content/plugins/docpro/readme.txt":
            return self._send(200, "=== Docpro ===\n\tStable tag: 2.0.1\n", "text/plain")
        if APP == "docpro" and (url.path == "/doctors/" or query.get("pagename") == ["doctors"]):
            listing = True
        elif APP == "docpro_crawl" and url.path == "/find-a-doctor/":
            listing = True
        else:
            listing = False
        if listing:
            name = query.get("template_name", [""])[0]
            if VULN and name.endswith("../etc/passwd"):
                return self._send(200, PASSWD)
            if VULN and name:
                return self._send(200, "<main></main>")
            return self._send(200, LISTING)
        if APP == "docpro_crawl" and url.path == "/":
            return self._send(200, '<a href="/find-a-doctor/">Find a doctor</a>')
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        action = form.get("action", [""])[0]
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if APP == "rad" and action == "en_need_suspended_rad_ajax":
            # fixed builds answer an empty list to anonymous callers
            return self._send(200, '{"en_need_suspended_rad":false}' if VULN else "[]0")
        if VULN and APP == "sao" and action == "sao_options_function_tabs_item":
            data = unquote(form.get("option_tabs", [""])[0])
            found = re.search(r's:4:"name";s:\d+:"([A-Za-z0-9]+)"', data)
            if found:
                return self._send(200, '<label for="sao_label_n[n][n]">%s</label>' % found.group(1))
        if VULN and APP == "ssquiz" and action == "ssquiz_response":
            data = zlib.decompress(base64.b64decode(form.get("info", [""])[0])).decode("latin-1")
            found = re.search(r's:8:"question";s:\d+:"([A-Za-z0-9]+)"', data)
            if found:
                return self._send(200, '<div class="ssquiz_question"><p>%s</p></div>'
                                  '<div class="ssquiz_hidden_info">x</div>' % found.group(1))
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
