#!/usr/bin/env python3
"""WordPress plugin mock for lot 5384: phpinfo() WP, WP Cookie Consent, Send PDF for CF7, WP Child Theme Generator.

LOT_PRODUCT picks the plugin, MOCK_MODE=vuln|patched its release, LOT_VARIANT=subdir|noproof|catchall|noreadme|other.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "")
VARIANT = os.environ.get("LOT_VARIANT", "")
PREFIX = "/wordpress" if VARIANT == "subdir" else ""

# slug, readme file, readme title, vulnerable release, fixed release
PLUGINS = {
    "phpinfo": ("phpinfo-wp", "readme.txt", "phpinfo() WP", "5.0", "6.0"),
    "cookie": ("gdpr-cookie-consent", "README.txt", "WP Cookie Consent ( for GDPR, CCPA & ePrivacy )", "3.0.2", "3.1.0"),
    "sendpdf": ("send-pdf-for-contact-form-7", "readme.txt", "Send PDF for Contact Form 7", "1.0.2.3", "1.0.2.4"),
    "childgen": ("wp-child-theme-generator", "readme.txt", "WP Child Theme Generator", "1.1.1", "1.1.2"),
}
SLUG, README, TITLE, OLD, NEW = PLUGINS.get(PRODUCT, ("none", "readme.txt", "None", "1.0", "1.1"))
EXTENSIONS = (
    '  <div id="phpinfo-extensions" style="margin-top:50px">\n    <ul class="phpinfo-extensions">'
    "<li><input type='checkbox' id='phpinfo-extension' name='Core' value='Core' checked disabled>"
    "<label for='Core'>Core</label></li></ul>  </div>\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=None):
        data = body.encode()
        self.send_response(code)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if VARIANT == "other" or not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        base = f"/wp-content/plugins/{SLUG}/"
        if path == base + README and VARIANT != "noreadme":
            tag = OLD if VULN else NEW
            return self._send(200, f"=== {TITLE} ===\nContributors: mock\nStable tag: {tag}\n")
        query = parse_qs(url.query)
        redirect = f"http://{self.headers.get('Host')}{PREFIX}/wp-admin/admin.php?page=gdpr-cookie-consent#policy_data"
        if PRODUCT == "phpinfo" and path.startswith(base + "views/"):
            # catchall answers every view name with the list, noproof never serves it
            if VARIANT == "catchall":
                return self._send(200, EXTENSIONS)
            if path == base + "views/extension.php" and VARIANT != "noproof":
                return self._send(200, EXTENSIONS if VULN else "Unauthorized Access")
            return self._send(404, "Not found")
        if PRODUCT == "cookie" and path == "/wp-admin/admin-post.php" and query.get("page") == ["gdpr-cookie-consent"]:
            asked = query.get("action") == ["policy_delete"] and "id" in query
            if VARIANT == "catchall" or (VULN and asked and VARIANT != "noproof"):
                return self._send(400, "", {"Location": redirect})
            return self._send(400)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
