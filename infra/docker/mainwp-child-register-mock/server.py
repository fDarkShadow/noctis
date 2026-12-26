#!/usr/bin/env python3
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln / vuln53: 5.2 / 5.3, not connected, no unique ID; uniqueid / connected: 5.2 protected; patched: 5.3.4;
# silent: 5.3.3 whose registration never reaches the plugin (version only); hidden: vulnerable with the readme forbidden,
# as the plugin's .htaccess does; other: a WordPress site without the plugin;
# cron / cron_patched: registration and readme unreachable, 5.3.3 / 5.3.4 only in the wp-cron header
MODE = os.environ.get("MAINWP_MODE", "patched")
VERSION = {"patched": "5.3.4", "silent": "5.3.3"}.get(MODE, "5.2")
REPLIES = {
    "vuln": "Unexisting administrator user. Please verify that it is an existing administrator.",
    "vuln53": "Unable to connect to the site. Please verify that your Admin Username and Password are correct and try again.",
    "uniqueid": "This child site is set to require a unique security ID. Please enter it before the connection can be established.",
    "connected": "Public key already set. Please deactivate &amp; reactivate the MainWP Child plugin on the child site and try again.",
    "patched": "Your current MainWP Dashboard version is not compatible with the new connection protocol.",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE in ("cron", "cron_patched") and urlsplit(self.path).path == "/wp-cron.php":
            self.send_response(200)
            self.send_header("X-MainWP-Child-Version", "5.3.3" if MODE == "cron" else "5.3.4")
            self.send_header("Content-Length", "11")
            self.end_headers()
            return self.wfile.write(b"MainWP Test")
        if urlsplit(self.path).path == "/wp-content/plugins/mainwp-child/readme.txt" and MODE not in ("hidden", "other", "cron", "cron_patched"):
            return self._send(200, "=== MainWP Child - Securely Connects to the MainWP Dashboard ===\nStable tag: %s\n" % VERSION,
                              "text/plain")
        if urlsplit(self.path).path == "/":
            return self._send(200, '<html><link href="/wp-content/themes/a/style.css">Home</html>')
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if urlsplit(self.path).path == "/" and form.get("function") == ["register"] and (MODE in REPLIES or MODE == "hidden"):
            reply = base64.b64encode(json.dumps({"error": REPLIES["vuln" if MODE == "hidden" else MODE]}).encode()).decode()
            return self._send(200, "<mainwp>%s</mainwp>" % reply)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
