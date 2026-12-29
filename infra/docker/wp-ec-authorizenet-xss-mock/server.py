#!/usr/bin/env python3
"""WordPress with EC Authorize.net (CVE-2025-46487).

ECA_MODE vuln|patched (patched escapes the amount; its readme announces 0.3.4, a made-up fixed release).
ECA_PREFIX: subdirectory. ECA_VARIANT: "unconfigured" (the plugin only prints its settings notice) or
"other" (unrelated site that echoes its query).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("ECA_MODE", "patched") == "vuln"
PREFIX = os.environ.get("ECA_PREFIX", "")
VARIANT = os.environ.get("ECA_VARIANT", "")


def form(amount):
    # WordPress adds slashes to request values; the plugin prints them as they are
    amount = amount.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
    if not VULN:
        amount = html.escape(amount)
    return ("<div id='ec_authorize_form_div'><form name='auth_form' id='auth_form' method='post'>"
            "<input type='hidden' name='x_login' value='lab' />"
            "<input type='hidden' name='x_amount' value='%s' /></form></div>" % amount)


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
        params = parse_qs(url.query, keep_blank_values=True)
        if VARIANT == "other":
            self._send(200, "<html><body>You asked for: %s</body></html>" % unquote(url.query))
        elif (url.path == PREFIX + "/wp-admin/admin-ajax.php"
              and params.get("action") == ["wp_tp_authorize_net_ajax"]):
            if VARIANT == "unconfigured":
                self._send(200, "<h3 style='color:red;'>Please Update the followings to get your "
                                "Authorize.net button/form</h3>")
            else:
                self._send(200, form(params.get("custom_amount", ["10"])[0]))
        elif url.path == PREFIX + "/wp-content/plugins/ec-authorizenet/readme.txt":
            version = "0.3.3" if VULN else "0.3.4"
            self._send(200, "=== EC Authorize.net ===\nStable tag: %s\n" % version, "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
