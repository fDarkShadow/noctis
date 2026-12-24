#!/usr/bin/env python3
"""miniOrange Social Login mock (CVE-2025-47670).

MODE: vuln (inclusion works), patched (app name allow-list), readme (vulnerable readme, no login
button), catchall (every redirect answers an OPML document), other (another plugin's readme).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MINIORANGE_MODE", "patched")
NONCE = "3f9a1c77be"
OPML = ('<?xml version="1.0"?>\n<opml version="1.0">\n<head>\n<title>Links for Mock</title>\n'
        '<!-- generator="WordPress/6.8" -->\n</head>\n<body>\n</body>\n</opml>\n')
BUTTONS = ("<link href='/wp-content/plugins/miniorange-login-openid/includes/css/x.css'>\n"
           "<script>var custom_nonce = '%s';</script>\n" % NONCE)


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
        if url.path == "/wp-content/plugins/miniorange-login-openid/readme.txt":
            name = "Some Other Plugin" if MODE == "other" else "miniOrange Social Login and Register"
            version = "7.6.10" if MODE in ("vuln", "readme", "other") else "7.7.0"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version), "text/plain")
        if query.get("option") == ["oauthredirect"] and query.get("wp_nonce") == [NONCE]:
            app = query.get("app_name", [""])[0]
            if MODE == "catchall" or (MODE == "vuln" and app == "../../../../wp-links-opml"):
                return self._send(500, OPML)
            if MODE == "vuln":
                return self._send(500, "<b>Warning</b>: Failed to open stream: No such file or directory")
            return self._send(500, "<div class='wp-die-message'>Invalid social app specified.</div>")
        if url.path == "/wp-login.php" and MODE in ("vuln", "patched", "catchall"):
            return self._send(200, "<html><body class='login'>%s</body></html>" % BUTTONS)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
