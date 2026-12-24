#!/usr/bin/env python3
"""Mock for CVE-2024-12613, 12849, 12864, 13180 and 13184. LOT_MODE selects the product and the behaviour."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT_MODE", "other")
SUB = os.environ.get("LOT_SUBDIR", "")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
NONCE = "0a1b2c3d4e"
READMES = {
    "pm_vuln": ("passwords-manager", "Passwords Manager", "1.4.8"),
    "pm_patched": ("passwords-manager", "Passwords Manager", "1.5.1"),
    "pm_nononce": ("passwords-manager", "Passwords Manager", "1.4.8"),
    "elv_vuln": ("error-log-viewer-wp", "Error Log Viewer By WP Guru", "1.0.1.3"),
    "elv_patched": ("error-log-viewer-wp", "Error Log Viewer By WP Guru", "1.0.4"),
    "elv_catchall": ("error-log-viewer-wp", "Error Log Viewer By WP Guru", "1.0.4"),
    "wpx_vuln": ("wpextended", "WP Extended", "3.0.12"),
    "wpx_off": ("wpextended", "WP Extended", "3.0.12"),
    "wpx_patched": ("wpextended", "WP Extended", "3.0.13"),
    "wpx_slow": ("wpextended", "WP Extended", "3.0.13"),
}
AVALANCHE = {"av_vuln": "6.4.6.102", "av_patched": "6.4.7.160"}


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

    def _path(self):
        path = urlsplit(self.path).path
        if SUB:
            if not path.startswith(SUB + "/"):
                return ""
            path = path[len(SUB):]
        return path

    def do_GET(self):
        path = self._path()
        if MODE in READMES:
            slug, name, version = READMES[MODE]
            if path == "/wp-content/plugins/%s/readme.txt" % slug:
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version), "text/plain")
            if path == "/" and MODE in ("pm_vuln", "pm_patched"):
                return self._send(200, '<html><script>var MyAjax = {"ajaxurl":"x","security_nonce":"%s"};</script></html>' % NONCE)
            if path == "/" and MODE == "pm_nononce":
                return self._send(200, "<html>home</html>")
            if path == "/wp-admin/admin-post.php" and MODE.startswith("wpx"):
                sleep = re.search(r"SLEEP\((\d+)\)", self.headers.get("Client-IP", ""))
                if sleep and MODE == "wpx_vuln":
                    time.sleep(min(int(sleep.group(1)), 10))
                if MODE == "wpx_slow":
                    time.sleep(5)
                return self._send(200, "")
        if MODE in AVALANCHE and path == "/AvalancheWeb/login.jsf":
            return self._send(200, "<html><head><title>Avalanche - User Login</title><link rel=\"stylesheet\" "
                              "href=\"/AvalancheWeb/css/login.css?v=%s\"/></head></html>" % AVALANCHE[MODE])
        if MODE.startswith("qa_") and path == "/qanything/":
            return self._send(200, "<html><head><title>QAnything</title></head></html>")
        if MODE == "qa_vuln" and path == "/api/health_check":
            return self._send(200, '{"code":200,"msg":"success"}', "application/json")
        return self._send(404, "Not found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("utf-8", "replace")).items()}
        if self._path() != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found", "text/plain")
        action = form.get("action")
        if MODE.startswith("pm_") and action == "decrypt_pass":
            m = re.search(r"CONCAT\(0x4e4f43544953,(\d+)\*(\d+)\)", form.get("prefix", ""))
            if MODE == "pm_vuln" and m and form.get("security_nonce") == NONCE and form.get("saction") == "encrypt":
                return self._send(200, "NOCTIS%d" % (int(m.group(1)) * int(m.group(2))))
            return self._send(200, "You do not have permission to manage this data.")
        if action == "elvwp_log_download" and form.get("elvwp_error_log_download"):
            if MODE == "elv_catchall":
                return self._send(200, PASSWD, "application/octet-stream")
            if MODE == "elv_vuln":
                body = PASSWD if form.get("elvwp_error_log") == "/etc/passwd" else ""
                return self._send(200, body, "application/octet-stream")
            if MODE == "elv_patched":
                return self._send(200, "You do not have sufficient permissions to access this page.")
        return self._send(400, "0", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
