#!/usr/bin/env python3
"""Mock for lot 588: GamiPress, WP Directory Kit, JetAppointment and a tinyhttp application.

L588_PRODUCT: gamipress | wdk | jet | tinyhttp
L588_MODE:    vuln | patched
L588_VARIANT: "" | other | catchall | noproof | libs
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("L588_PRODUCT", "")
VULN = os.environ.get("L588_MODE", "patched") == "vuln"
VARIANT = os.environ.get("L588_VARIANT", "")
PASSWD = "root:x:0:0:root:/root:/bin/sh\n"
OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n<head><title>Links</title></head>\n<body></body>\n</opml>\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _page(self, body, **kw):
        self._send(200, f"<html><body>{body}</body></html>", **kw)

    def do_GET(self):
        url = urlsplit(self.path)
        getattr(self, "_" + PRODUCT)(url.path, parse_qs(url.query), None)

    def do_POST(self):
        url = urlsplit(self.path)
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))
        getattr(self, "_" + PRODUCT)(url.path, parse_qs(url.query), form)

    def _readme(self, title, old, new):
        self._send(200, f"\ufeff=== {title} ===\r\nStable tag: {old if VULN else new}\r\n", "text/plain")

    def _gamipress(self, path, query, form):
        if VARIANT == "catchall":
            return self._send(200, "[]", "application/json", {"X-WP-Total": "1"})
        if VARIANT == "other":
            return self._send(404, "Not found")
        if path == "/wp-content/plugins/gamipress/readme.txt":
            return self._readme("GamiPress", "8.2.3", "8.2.4")
        if path == "/" and query.get("rest_route") == ["/wp/v2/gamipress-posts"]:
            relation = query.get("filter[date_query][before][relation]", [""])[0]
            total = 1
            if VARIANT == "noproof":
                total = 0
            elif VULN and "1337*3=4012" in relation:
                total = 0
            return self._send(200, "[]", "application/json", {"X-WP-Total": str(total)})
        return self._send(404, "Not found")

    def _wdk(self, path, query, form):
        if VARIANT == "catchall":
            return self._send(200, OPML + "Missing VIEW file: x.php")
        if VARIANT == "other":
            return self._page("Welcome")
        if path == "/wp-content/plugins/wpdirectorykit/README.txt":
            return self._readme("WP Directory Kit", "1.6.5", "1.6.6")
        if path != "/":
            return self._send(404, "Not found")
        if query.get("page_id") != ["5"]:
            return self._page('<a href="/?page_id=5">Search</a>')
        widget = '<div class="wdk-field wdk_search_field_address INPUTBOX">Address</div>'
        value = (form or {}).get("field_type", [""])[0]
        if value and VULN and VARIANT != "noproof":
            if value.endswith("wp-links-opml"):
                widget = OPML
            else:
                widget = f"Missing VIEW file: {value}.php"
        return self._page(widget)

    def _jet(self, path, query, form):
        if VARIANT == "other" or path != "/":
            return self._page("Welcome") if path == "/" else self._send(404, "Not found")
        base = "/wp-content/plugins/jet-appointments-booking/assets"
        if VARIANT == "libs":
            return self._page(f'<script src="{base}/lib/flatpickr/flatpickr.min.js?ver=2.1.0"></script>')
        version = "2.5.3" if VULN else "2.5.4"
        return self._page(f'<script src="{base}/js/public/appointments-init.min.js?ver={version}"></script>')

    def _tinyhttp(self, path, query, form):
        headers = {} if VARIANT == "other" else {"X-Powered-By": "tinyhttp"}
        attachment = dict(headers, **{"Content-Disposition": "attachment; filename=passwd"})
        if VARIANT == "catchall":
            return self._send(200, PASSWD, "application/octet-stream", attachment)
        if path == "/":
            return self._page('<a href="/download?file=report.txt">report</a>', headers=headers)
        if path == "/download":
            name = unquote(query.get("file", [""])[0])
            if ".." in name:
                if VULN and name.endswith("etc/passwd"):
                    return self._send(200, PASSWD, "application/octet-stream", attachment)
                return self._send(500, 'path must not contain ".."', headers=headers)
            return self._send(200, "REPORT\n", "text/plain", headers)
        return self._send(404, "Not found", headers=headers)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
