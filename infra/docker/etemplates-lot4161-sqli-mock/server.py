#!/usr/bin/env python3
"""WordPress mock for the SQL injections of eTemplates, Wr Age Verification, Critical Site Intel,
LaunchPage.app Importer and Code Generator Pro (CVE-2024-55972/55976/55977/55978/55980).

PLUGIN: et | wr | csi | lp | cgp
MODE:
  vuln       the injected SQL is executed
  patched    the plugin answers without executing it
  subdir     vulnerable, WordPress under /blog
  echo       the request is reflected, nothing is executed (must stay clean)
  slow       every dynamic request is slow, whatever it asks (must stay clean)
  other      no plugin files or endpoints, the home page honours SLEEP (must stay clean)
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_plus

from mocklib import serve

PLUGIN = os.environ.get("PLUGIN", "et")
MODE = os.environ.get("MODE", "patched")

GATES = {
    "csi": ("critical-site-intel-stats/tcall.js", "var xmlHttp;\nfunction tcall(s) {}\n"),
    "lp": ("launchpage-app-importer/readme.txt", "=== LaunchPage.app Importer ===\n"),
    "cgp": ("code-generator-pro/readme.txt", "=== Code Generator Pro ===\n"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self, post):
        length = int(self.headers.get("Content-Length") or 0)
        form = unquote_plus(self.rfile.read(length).decode("latin-1")) if length else ""
        prefix = "/blog" if MODE == "subdir" else ""
        path, _, query = self.path.partition("?")
        query = unquote_plus(query)
        if not path.startswith(prefix):
            return self._send(404, "Not found")
        path = path[len(prefix):]
        asked_for = query + "&" + form

        if PLUGIN in GATES and path == "/wp-content/plugins/" + GATES[PLUGIN][0] and MODE != "other":
            return self._send(200, GATES[PLUGIN][1], "text/plain")

        reached = {
            "et": path == "/wp-content/plugins/etemplates/et-popup.php" and "id=" in query,
            "wr": post and path == "/wp-admin/admin-ajax.php" and "action=get_state" in form,
            "csi": path == "/" and "visitid=" in query,
            "lp": path == "/wp-admin/admin-ajax.php" and "action=launchpage_importer_update_page_content" in asked_for,
            "cgp": post and path == "/" and "code_generator_generate_generate=" in form,
        }[PLUGIN]
        if MODE == "other":
            reached = path == "/"
        if not reached:
            return self._send(200 if path == "/" else 404, "<html><body>Home</body></html>")

        if MODE == "echo":
            return self._send(200, "You asked for " + asked_for)
        if MODE == "slow":
            time.sleep(7)
        executed = MODE in ("vuln", "subdir", "other")
        sleep = re.search(r"SLEEP\((\d+)\)", asked_for)
        if executed and sleep:
            time.sleep(min(int(sleep.group(1)), 6))
        marker = "UNION SELECT" in asked_for and "CONCAT(0x6e6374,1337*3,0x716576)" in asked_for
        if PLUGIN == "et":
            return self._send(200, "nct4011qev" if executed and marker else "")
        if PLUGIN == "wr":
            name = "nct4011qev" if executed and marker else "India"
            return self._send(200, '{"type":"success","name":"%s","age":"9"}' % name, "application/json")
        if PLUGIN == "lp":
            return self._send(500, "<p>There has been a critical error on this website.</p>")
        return self._send(200, "<html><body>Home</body></html>")

    def do_GET(self):
        self._handle(False)

    def do_POST(self):
        self._handle(True)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
