#!/usr/bin/env python3
"""midi-Synth export action mock (CVE-2026-1306). Nothing is executed: the product printed by the uploaded PHP is computed.

MIDISYNTH_MODE:
  vuln     1.1.0, uploaded PHP "runs" once
  patched  2.0.0, only .mid / .midi names accepted
  noexec   1.1.0, the uploaded file is served as source (no PHP execution)
"""
import os
import base64
import re
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MIDISYNTH_MODE", "patched")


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

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("latin-1")

    FILES = {}
    NONCE = "0a1b2c3d4e"
    PLUGIN = "/wp-content/plugins/midi-synth/"

    def do_GET(self):
        if self.path == "/":
            self._send(200, '<html><script>var midiSynth_nonce     = "%s";</script></html>' % self.NONCE)
        elif self.path == self.PLUGIN + "readme.txt":
            ver = "2.0.0" if MODE == "patched" else "1.1.0"
            self._send(200, "=== midi-Synth ===\nStable tag: %s\n" % ver, "text/plain")
        elif self.path.startswith(self.PLUGIN + "sound/") and self.path.rsplit("/", 1)[1] in self.FILES:
            name = self.path.rsplit("/", 1)[1]
            src = self.FILES[name]
            m = re.search(r"echo 'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'; @unlink\(__FILE__\);", src)
            if MODE == "vuln" and m:
                del self.FILES[name]
                self._send(200, "NOCTIS%dEND" % (int(m.group(1)) * int(m.group(2))))
            else:
                self._send(200, src, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = parse_qs(self._body())
        name = data.get("fileName", [""])[0]
        if self.path != "/wp-admin/admin-ajax.php" or data.get("action", [""])[0] != "export" or data.get("nonce", [""])[0] != self.NONCE:
            self._send(400, "0")
        elif MODE == "patched" and not name.endswith((".mid", ".midi")):
            self._send(500, "file extension is incorrect: php")
        else:
            self.FILES[name] = base64.b64decode(data.get("fileMidi", [""])[0]).decode("latin-1")
            self._send(500, "<b>STEP 2: Create Job:</b><p>There has been a critical error on this website.</p>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
