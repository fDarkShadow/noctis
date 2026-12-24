#!/usr/bin/env python3
# Inert mock for the lot 690 tests (SAPIDO formSysCmd, Pegasus CMS submit.php, Hybrid Composer AJAX).
# Nothing is executed: the multiplication is parsed and computed.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("LOT690_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    output = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self):
        self._send(200, '<textarea rows="15" name="msg" cols="80" wrap="virtual">%s</textarea>' % Handler.output)

    def do_GET(self):
        if MODE == "vuln" and self.path == "/syscmd.asp":
            return self._page()
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
        if MODE == "echo":  # reflects whatever it receives
            return self._send(200, raw + " " + str(form))
        if self.path == "/goform/formSysCmd":
            m = re.fullmatch(r"echo NOCTIS\$\(\((\d+)\*(\d+)\)\)", form.get("sysCmd", ""))
            if MODE != "vuln" or not m:
                return self._send(403, "Forbidden")
            Handler.output = "NOCTIS%d\n" % (int(m[1]) * int(m[2]))
            self.send_response(302)
            self.send_header("Location", "/syscmd.asp")
            self.send_header("Content-Length", "0")
            return self.end_headers()
        if self.path == "/file/includes/plugins/extra_fields/submit.php":
            m = re.fullmatch(r'printf\("NOCTIS%d",(\d+)\*(\d+)\);exit;phpinfo', form.get("action", ""))
            if MODE == "vuln" and m:
                return self._send(200, "NOCTIS%d" % (int(m[1]) * int(m[2])))
            return self._send(200, "")
        if self.path == "/wp-admin/admin-ajax.php":
            if form.get("action") != "hc_ajax_save_option":
                return self._send(400, "0")
            if MODE != "vuln":
                return self._send(200, "0")
            name = form.get("option_name", "")
            if name in ("alloptions", "notoptions"):
                return self._send(200, "%s is a protected WP option and may not be modified" % name)
            return self._send(200, "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
