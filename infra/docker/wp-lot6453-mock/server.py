#!/usr/bin/env python3
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "")
STATE = os.environ.get("LOT_STATE", "patched")  # vuln | patched | other | ...

# slug: (readme title, vulnerable release, fixed release, public asset)
PLUGINS = {
    "reuters": ("reuters-direct", "Reuters Direct", "3.0.0", "3.0.1", None),
    "quickview": ("woo-quickview", "Quick View for WooCommerce", "2.2.17", "2.2.18",
                  "public/assets/css/style.css"),
    "mxchat": ("mxchat-basic", "MxChat - AI Chatbot for WordPress", "2.5.5", "2.5.6",
               "includes/../css/chat-style.css"),
    "wpmembers": ("wp-members", "WP-Members Membership Plugin", "3.5.4.4", "3.5.4.5",
                  "assets/css/forms/generic-no-float.min.css"),
    "kiotviet": ("kiotvietsync", "KiotViet Sync", "1.8.5", "1.8.6", None),
}
SLUG, TITLE, OLD, NEW, ASSET = PLUGINS.get(PRODUCT, ("", "", "", "", None))
VERSION = NEW if STATE == "patched" else OLD
FATAL = (b"<p>There has been a critical error on this website.</p><p><a href=\"https://wordpress.org/"
         b"documentation/article/faq-troubleshooting/\">Learn more about troubleshooting WordPress.</a></p>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        if STATE == "other":
            if url.path == "/":
                return self._send(200, "<html><head></head><body>Another site</body></html>")
            return self._send(404, "Not found")
        if url.path == "/":
            link = ""
            if ASSET:
                link = ('<link rel="stylesheet" href="/wp-content/plugins/%s/%s?ver=%s" media="all" />'
                        % (SLUG, ASSET, VERSION))
            return self._send(200, "<html><head>%s</head><body>WordPress</body></html>" % link)
        if url.path == "/wp-content/plugins/%s/readme.txt" % SLUG and STATE != "noreadme":
            return self._send(200, "=== %s ===\nContributors: lab\nStable tag: %s\n\n== Changelog ==\n\n"
                              "= %s =\n* Changes.\n" % (TITLE, VERSION, VERSION), "text/plain")
        if url.path == "/wp-admin/admin-ajax.php":
            if STATE == "broken":
                return self._send(500, FATAL)
            if PRODUCT == "quickview" and query.get("action") == ["wqv_popup_content"] and STATE != "inactive":
                if STATE == "patched":
                    return self._send(404, "Not Found")
                return self._send(500, FATAL)
            return self._send(400, "0")
        return self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if STATE == "echo":
            return self._send(200, raw, "application/json")
        route = parse_qs(url.query).get("rest_route")
        if PRODUCT != "kiotviet" or STATE in ("other", "norest") or route != ["/admin/v1/query"]:
            return self._send(404, "Not found")
        try:
            data = json.loads(raw)
            key, action = data.get("client_key"), str(data.get("action", ""))
        except (ValueError, AttributeError):
            return self._send(500, FATAL)
        if STATE != "patched" and key == "dasdasd23423JFHDJKFHJD":
            reply = {"status": "error", "data": None, "error": {"status": 404}, "errorCode": "",
                     "message": "Action invalid: " + action}
        else:
            reply = {"status": "error", "data": None, "error": {"status": 503}, "errorCode": "",
                     "message": "Forbidden"}
        return self._send(200, json.dumps(reply, separators=(",", ":")), "application/json; charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
