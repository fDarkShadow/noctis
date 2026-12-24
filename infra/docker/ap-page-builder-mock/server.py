#!/usr/bin/env python3
"""PrestaShop AP Page Builder CVE-2024-6648: vuln, patched (file ignored), catchall, other (no module)."""
import os
import base64
import json
from urllib.parse import parse_qs, urlparse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("APPB_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        if MODE == "catchall":
            return self._send(200, '<div class="ApColumn">ApPageBuilder</div>\n' + PASSWD)
        if url.path == "/":
            markup = "<div>shop</div>" if MODE == "other" else '<script src="/modules/appagebuilder/views/js/script.js"></script>'
            return self._send(200, markup)
        if MODE == "other":
            return self._send(404, "Not found")
        if url.path == "/modules/appagebuilder/config.xml":
            return self._send(200, "<module><name><![CDATA[appagebuilder]]></name></module>", "text/xml")
        if url.path == "/modules/appagebuilder/apajax.php":
            cfg = json.loads(base64.b64decode(parse_qs(url.query)["config"][0]))
            if MODE == "vuln" and cfg.get("product_item_path") == "/etc/passwd":
                return self._send(200, PASSWD)
            return self._send(200, "")
        self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
