#!/usr/bin/env python3
import os, re, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs
from mocklib import serve

# vuln: plugin 2.7.2. patched: 2.7.3 (value quoted). bare: WordPress without the plugin.
MODE = os.environ.get("CSC_MODE", "patched")
NONCE = "0a1b2c3d4e"
HOME = ('<html><head><script id="tc_csca-country-auto-script-js-extra">\nvar tc_csca_auto_ajax = '
        '{"ajax_url":"http:\\/\\/localhost\\/wp-admin\\/admin-ajax.php","nonce":"' + NONCE + '"};\n</script></head><body>Site</body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        return {k: v[0] for k, v in parse_qs(raw).items()}

    def do_GET(self):
        if self.path == "/":
            self._send(200, "<html><body>Site</body></html>" if MODE == "bare" else HOME)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        form = self._form()
        if self.path != "/wp-admin/admin-ajax.php" or MODE == "bare" or form.get("action") != "tc_csca_get_states":
            self._send(400, "0")
            return
        if form.get("nonce_ajax") != NONCE:
            self._send(403, "-1")
            return
        m = re.fullmatch(r"0 UNION SELECT 1,CONCAT\(0x([0-9a-f]+),(\d+)\*(\d+)\),3", form.get("cnt", ""))
        if MODE == "vuln" and m:
            name = bytes.fromhex(m[1]).decode() + str(int(m[2]) * int(m[3]))
            self._send(200, '[{"id":"1","name":"' + name + '","country_id":"3"}]')
        else:
            self._send(200, "[]")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
