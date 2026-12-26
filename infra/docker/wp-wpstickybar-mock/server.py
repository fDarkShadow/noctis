#!/usr/bin/env python3
"""WpStickyBar mock for CVE-2024-5765.

WSB_MODE:
  vuln       stickybar_display runs the injected SLEEP; README.txt 2.1.0
  patched    banner_id is cast to an integer (no delay); README.txt 2.1.1
  blocked    a firewall answers 403 to the injection; README.txt 2.1.0 (version-only finding)
  slow       every request is slow, injected or not (must stay clean); no README.txt
  other      another plugin's README.txt, admin-ajax.php answers "0" (must stay clean)
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WSB_MODE", "patched")
SLEEP = re.compile(r"^\(SELECT -1 FROM \(SELECT SLEEP\((\d+)\)\)x\) GROUP BY 1$")
README = "/wp-content/plugins/wpstickybar-sticky-bar-sticky-header/README.txt"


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

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(errors="replace"))
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        match = SLEEP.match(form.get("banner_id", [""])[0])
        if MODE == "slow":
            time.sleep(6)
        elif MODE == "blocked":
            return self._send(403, "Forbidden")
        elif MODE == "vuln" and form.get("action") == ["stickybar_display"] and match:
            time.sleep(int(match.group(1)))
        elif MODE == "other":
            return self._send(400, "0")
        return self._send(200, "0")

    def do_GET(self):
        if urlsplit(self.path).path == README and MODE != "slow":
            version = "2.1.1" if MODE == "patched" else "2.1.0"
            owner = "someoneelse" if MODE == "other" else "wpstickybar"
            return self._send(200, "=== Plugin Name ===\nContributors: %s\nStable tag: %s\n" % (owner, version),
                              "text/plain")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
