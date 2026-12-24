#!/usr/bin/env python3
"""WordPress mock for the lot 2113 file deletion / SQL injection tests. Nothing is ever deleted.

LOT2113_PRODUCT: wprecovery | formgent | exact | swpe. LOT2113_MODE: vuln | patched.
LOT2113_VARIANT: other (another plugin), noroute (vulnerable readme, request refused), nodelay (no database wait),
slow (every request is slow), catchall (every path answers 200 with the same page, readme included).
"""
import base64
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT2113_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT2113_PRODUCT", "")
VARIANT = os.environ.get("LOT2113_VARIANT", "")

# slug, readme title, last vulnerable release, patched release (the two closed plugins have none: hypothetical)
PLUGINS = {
    "wprecovery": ("wprecovery", "WPRecovery", "2.0", "2.1"),
    "formgent": ("formgent", "FormGent", "1.0.3", "1.0.4"),
    "exact": ("e-xact-hosted-payment", "E-xact | Hosted Payment |", "2.0", "2.1"),
    "swpe": ("simple-wp-events", "Simple WP Events", "1.8.17", "1.9.0"),
}

CATCHALL = "<html><title>Welcome</title><body>1 There Was No File To Remove: File not found</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.handle_any(b"")

    def do_POST(self):
        self.handle_any(self.rfile.read(int(self.headers.get("Content-Length") or 0)))

    def handle_any(self, raw):
        if VARIANT == "slow":
            time.sleep(3.2)
        if VARIANT == "catchall":
            return self._send(200, CATCHALL)
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        slug, title, old, new = PLUGINS[PRODUCT]
        if VARIANT == "other":
            if url.path.startswith("/wp-content/plugins/"):
                return self._send(200, "=== Akismet ===\nStable tag: 1.0.0\n", "text/plain")
            return self._send(404, "Not found")
        # Simple WP Events ships README.txt, in capitals
        readme = "README.txt" if PRODUCT == "swpe" else "readme.txt"
        if url.path == f"/wp-content/plugins/{slug}/{readme}":
            return self._send(200, f"=== {title} ===\nStable tag: {old if VULN else new}\n", "text/plain")
        blocked = VARIANT == "noroute"
        if PRODUCT == "formgent" and query.get("rest_route") == ["/formgent/responses/attachments"]:
            return self.formgent(raw, query, blocked)
        if PRODUCT == "exact" and url.path == f"/wp-content/plugins/{slug}/downloadBackup.php":
            return self.exact(raw, blocked)
        if url.path == "/wp-admin/admin-ajax.php" and self.command == "POST":
            return self.ajax(parse_qs(raw.decode(errors="replace")), blocked)
        return self._send(404, "Not found")

    def formgent(self, raw, query, blocked):
        if blocked or self.command != "POST" or query.get("_method") != ["DELETE"]:
            return self._send(401, '{"code":"rest_forbidden"}', "application/json")
        name = base64.b64decode(json.loads(raw or b"{}").get("file_token", "")).decode(errors="replace")
        if not re.fullmatch(r"noctis-[0-9a-f]+\.tmp", name):
            return self._send(500, "mock: only missing test files are accepted")
        if VULN:
            body = {"data": {"status_code": 404}, "message": "File not found"}
        else:
            body = {"data": {"status_code": 400}, "message": "Invalid file path"}
        return self._send(body["data"]["status_code"], json.dumps(body), "application/json")

    def exact(self, raw, blocked):
        if blocked:
            return self._send(403, "Forbidden")
        if not VULN:
            return self._send(404, "Not found")
        if not parse_qs(raw.decode(errors="replace")).get("download_current_backup"):
            return self._send(200, "")
        return self._send(200, "<head>\n<title>Backup Removed</title>\n</head>\n<body>There Was No File To Remove<br></body>")

    def ajax(self, form, blocked):
        action = form.get("action", [""])[0]
        if PRODUCT == "wprecovery" and action == "delete_ocrb_backup":
            value = form.get("data[id]", [""])[0]
            m = re.fullmatch(r"-1\+\(SELECT 0 FROM \(SELECT SLEEP\((\d)\)\)n\)", value)
            if not m:
                return self._send(500, "mock: only the no-row value is accepted")
            if VULN and VARIANT != "nodelay":
                time.sleep(int(m.group(1)) * 2)
            return self._send(200, "")
        if PRODUCT == "swpe" and action == "wpe_delete_file" and VULN and not blocked:
            return self._send(200, "1", "application/json")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
