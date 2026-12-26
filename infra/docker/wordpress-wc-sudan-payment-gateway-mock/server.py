#!/usr/bin/env python3
"""Sudan Payment Gateway for WooCommerce mock (CVE-2024-50494).

WC_SUDAN_PAYMENT_GATEWAY_MODE: vuln or patched (upload refused). MOCK_PHP=off: stored files are served as text.
MOCK_OTHER=1: the readme belongs to another plugin. No PHP is executed: a stored file that
prints "NOCTIS".(a*b) answers with the result and is removed.
"""
import os
import re
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WC_SUDAN_PAYMENT_GATEWAY_MODE", "patched") == "vuln"
RUN_PHP = os.environ.get("MOCK_PHP", "on") != "off"
OTHER = os.environ.get("MOCK_OTHER") == "1"
FILES = {}
SLUG = "wc-sudan-payment-gateway"
README = ('=== Sudan Payment Gateway for WooCommerce ===\nStable tag: 1.2.2\n') if VULN else ('=== Sudan Payment Gateway for WooCommerce ===\nStable tag: 1.2.3\n')
MEDIA = {}


def parts(content_type, raw):
    """multipart/form-data -> {name: (filename, content)}, bytes kept as latin-1."""
    msg = BytesParser(policy=HTTP).parsebytes(b"Content-Type: " + content_type.encode() + b"\r\n\r\n" + raw)
    out = {}
    for p in msg.iter_parts() if msg.is_multipart() else []:
        out[p.get_param("name", header="content-disposition")] = (p.get_filename(), p.get_payload(decode=True))
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _raw(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def _stored(self, path):
        content = FILES.get(path)
        if content is None:
            return self._send(404, "Not found", "text/plain")
        code = re.search(r'<\?php echo "NOCTIS"\.\((\d+)\*(\d+)\); @unlink\(__FILE__\);', content)
        if RUN_PHP and code:
            del FILES[path]
            return self._send(200, content[:code.start()] + "NOCTIS%d" % (int(code[1]) * int(code[2])))
        self._send(200, content, "text/plain")

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/wp-content/plugins/%s/readme.txt" % SLUG:
            readme = "=== Another Plugin ===\nStable tag: 1.0\n" if OTHER else README
            return self._send(200, readme, "text/plain")
        route = parse_qs(u.query).get("rest_route", [""])[0]
        if route.startswith("/wp/v2/media/") and route.rsplit("/", 1)[1] in MEDIA:
            url = ("http://wp.invalid" + MEDIA[route.rsplit("/", 1)[1]]).replace("/", "\\/")
            return self._send(200, '{"status":"inherit","source_url":"%s"}' % url, "application/json")
        self._stored(u.path)

    def do_POST(self):
        u = urlsplit(self.path)
        f = parts(self.headers.get("Content-Type", ""), self._raw())
        if u.path != "/wp-admin/admin-ajax.php" or f.get("action", (None, b""))[1] != b"invoice_response":
            return self._send(400, "0")
        if not VULN:
            return self._send(403, "-1")
        name, content = f.get("file", (None, b""))
        if not name or not content.startswith(b"GIF89a"):
            return self._send(200, "Error: The file must be an image and its size must not exceed 2MB.")
        number = 4000 + len(MEDIA)
        path = "/wp-content/uploads/sudan-payment-receipts/%d.%s" % (number, name.rsplit(".", 1)[-1])
        FILES[path] = content.decode("latin-1")
        MEDIA[str(number + 1)] = path
        self._send(200, str(number + 1))


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443
