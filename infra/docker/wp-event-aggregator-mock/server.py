#!/usr/bin/env python3
# Mock of WordPress with WP Event Aggregator. WPEA_MODE=vuln (1.9.5), patched (1.9.6), echo (reflects the decoded request), classic (vulnerable, theme without HTML5 captions) or
# nononce (vulnerable version, no nonce on the front page).
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus

from mocklib import serve

MODE = os.environ.get("WPEA_MODE", "patched")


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
        version = "1.9.6" if MODE == "patched" else "1.9.5"
        if self.path == "/wp-content/plugins/wp-event-aggregator/README.txt":
            return self._send(200, f"=== WP Event Aggregator: Import Eventbrite events ===\nStable tag: {version}\n",
                              "text/plain")
        if self.path == "/" and MODE != "nononce":
            return self._send(200, '<script>var wpea_ajax = {"ajaxurl":"/wp-admin/admin-ajax.php",'
                                   '"live_check_enabled":"no","nonce":"dbf294dbcc"};</script>')
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        if MODE == "echo":
            return self._send(200, unquote_plus(raw))
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        if self.path != "/wp-admin/admin-ajax.php" or form.get("action") != "wpea_load_paged_events":
            return self._send(400, "0")
        if form.get("nonce") != "dbf294dbcc":
            return self._send(403, "-1")
        html = '<div class="row_grid wpea_frontend_archive">No Events are found.</div>'
        found = re.search(r"\[caption width=50 caption=(\w+)\]", form.get("atts", ""))
        if MODE == "vuln" and found:
            html += f'<figure class="wp-caption alignnone">x<figcaption class="wp-caption-text">{found[1]}</figcaption></figure>'
        if MODE == "classic" and found:
            html += f'<div class="wp-caption alignnone">x<p class="wp-caption-text">{found[1]}</p></div>'
        # PHP's json_encode escapes "/" and quotes, as WordPress does.
        self._send(200, json.dumps({"success": True, "data": html}).replace("/", "\\/"), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
