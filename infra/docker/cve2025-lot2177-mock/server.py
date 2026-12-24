#!/usr/bin/env python3
"""Mock for CVE-2025-9073 (All in one Minifier), 9172 (Vibes) and 9322 (WP Full Pay).

LOT2177_PRODUCT picks the plugin (aiom|vibes|wpfs), LOT2177_MODE vuln|patched. LOT2177_VARIANT:
other (readme of another plugin, no plugin routes), blocked (readme only), restonly (no /wp-json),
slow (every plugin route answers late, injected or not), hiccup (one isolated late reply), noreadme.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT2177_PRODUCT", "")
VULN = os.environ.get("LOT2177_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT2177_VARIANT", "")
HICCUP = False
READMES = {
    "aiom": ("all-in-one-minifier", "All in one Minifier", "3.2", "3.3"),
    "vibes": ("vibes", "Vibes", "2.2.0", "2.2.1"),
    "wpfs": ("wp-full-stripe-free", "Stripe Payment Forms by WP Full Pay", "8.3.1", "8.3.2"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _sleep(self, value, pattern):
        """Delays like the database would when the vulnerable query receives `pattern`."""
        found = re.search(pattern, value)
        global HICCUP
        if VARIANT == "hiccup":
            # One isolated slow reply on a fixed target, on the first request that carries a sleep.
            if found and found.group(1) != "0" and not HICCUP:
                HICCUP = True
                time.sleep(4)
        elif VARIANT == "slow":
            time.sleep(4)
        elif VULN and found:
            time.sleep(int(found.group(1)))

    def do_GET(self):
        url = urlsplit(self.path)
        slug, name, old, new = READMES[PRODUCT]
        if url.path == "/wp-content/plugins/%s/readme.txt" % slug and VARIANT != "noreadme":
            title = "Another Plugin" if VARIANT == "other" else name
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, old if VULN else new), "text/plain")
        script = "/wp-content/plugins/all-in-one-minifier/admin/admin-ajax.php"
        if PRODUCT == "aiom" and url.path == script and VARIANT not in ("other", "blocked"):
            post_id = parse_qs(url.query).get("post_id", [""])[0]
            self._sleep(post_id, r"^-1 UNION SELECT SLEEP\((\d)\)$")
            return self._send(200, "")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        url = urlsplit(self.path)
        if VARIANT in ("other", "blocked"):
            return self._send(404, "Not found")
        if PRODUCT == "wpfs" and url.path == "/wp-admin/admin-ajax.php":
            args = {k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()}
            if args.get("action") != "wp_full_stripe_inline_payment_charge":
                return self._send(400, "0")
            self._sleep(args.get("wpfs-form-name", ""), r"' OR \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)a\)=2-- -$")
            return self._send(200, '{"success":false,"bindingResult":{"globalErrors":{"errors":'
                                   '["Invalid form name or form not found"]}}}', "application/json")
        rest = parse_qs(url.query).get("rest_route", [""])[0]
        route = url.path == "/wp-json/vibes/v1/beacon" and VARIANT != "restonly"
        if PRODUCT == "vibes" and (route or unquote(rest) == "/vibes/v1/beacon"):
            self._sleep(body, r"'\+\(SELECT SLEEP\((\d)\)\)\+\(SELECT 1 UNION SELECT 2\)\+'")
            return self._send(202, "", "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
