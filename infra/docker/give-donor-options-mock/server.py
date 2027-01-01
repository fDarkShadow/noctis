#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("GIVE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # vuln: 4.6.0 front page with donors; vuln_empty: no donor yet; vuln_old: older readme only;
    # patched: 4.6.1 (public options without donors); other: another product with a similar version
    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            opts = '{"isAdmin":"","adminUrl":"http://t/wp-admin/","donors":%s,"mode":"live"}'
            if MODE == "vuln":
                return self._page('var GiveDonationOptions = ' + opts % '{"1":"Jane Doe (jane@example.invalid)"}' + ';')
            if MODE == "vuln_empty":
                return self._page('var GiveDonationOptions = ' + opts % "[]" + ';')
            return self._page('var GiveCampaignOptions = {"isAdmin":"","currency":"USD"};')
        if url.path == "/wp-content/plugins/give/readme.txt":
            version = {"vuln": "4.6.0", "vuln_empty": "4.6.0", "vuln_old": "4.5.0", "patched": "4.6.1", "other": "4.5.0"}.get(MODE)
            name = "Other Plugin" if MODE == "other" else "GiveWP - Donation Plugin and Fundraising Platform"
            if version:
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version))
        self._send(404, "Not found")

    def _page(self, script):
        self._send(200, "<html><head><script>\n" + script + "\n</script></head><body></body></html>", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
