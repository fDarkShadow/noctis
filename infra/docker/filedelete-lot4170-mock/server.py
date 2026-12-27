#!/usr/bin/env python3
"""WordPress plugins with anonymous file deletion (CVE-2024-49253, -49315, -52371, -52447).

LOT4170_MODE: vuln or patched (no handler). MOCK_PRODUCT: the plugin slug.
MOCK_OTHER=1: another site with none of these plugins. MOCK_CATCHALL=1: every request gets the
product readme or the vulnerable reply. Nothing is ever deleted.
"""
import os
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT4170_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "analyse-uploads")
OTHER = os.environ.get("MOCK_OTHER") == "1"
CATCHALL = os.environ.get("MOCK_CATCHALL") == "1"
READMES = {
    "analyse-uploads": "=== Analyse Uploads ===\nStable tag: 0.5\n",
    "free-download-manager": "== FREE DOWNLOAD MANAGER ==\n\nFree Download Manager is a WordPress Download Manager for freebie digital downloads.\nStable tag: 1.0.0\n",
    "globe-gateway-e4": "=== Global Gateway e4 | Payeezy Gateway | ===\nStable tag: 2.0\n",
    "contact-page-with-google-map": "=== Contact Page With Google Map ===\nStable tag: 1.6.1\n",
}
GLOBE = ("<head>\n<title>Backup Removed</title>\n</head>\n<body>\nThere Was No File To Remove<br>\n</body>\n")
CONTACT = ("An error occured when attempting to delete your social media icon from the server. "
           "If this issue persists, please contact the plugin author.")


def harmless(f, param):
    """Only the file-free probes are accepted, so a feed naming a real path fails its test."""
    if param == "idlist":
        return f.get(param) == ""
    return f.get(param, "").lstrip("/").startswith("noctis-")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _reply(self, f):
        """The vulnerable reply of the selected plugin."""
        if PRODUCT == "analyse-uploads":
            return "null"
        if PRODUCT == "free-download-manager":
            rs = "../wp-content/uploads/" + f.get("zipname", "")
            return json.dumps({"msg": "success", "rs": rs}, separators=(",", ":")).replace("/", "\\/")
        return GLOBE if PRODUCT == "globe-gateway-e4" else CONTACT

    def do_GET(self):
        path = urlsplit(self.path).path
        if CATCHALL:
            return self._send(200, READMES[PRODUCT] + self._reply({}))
        if not OTHER and path == "/wp-content/plugins/%s/readme.txt" % PRODUCT:
            return self._send(200, READMES[PRODUCT], "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        path = urlsplit(self.path).path
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        f = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
        if CATCHALL:
            return self._send(200, self._reply(f))
        if OTHER:
            return self._send(404, "Not found")
        ajax = {"analyse-uploads": ("jpn_time_to_die", "idlist"),
                "free-download-manager": ("unlink_zip_file", "zipname")}
        direct = {"globe-gateway-e4": ("downloadBackup.php", "download_current_backup"),
                  "contact-page-with-google-map": ("remove_social_icon.php", "file_path")}
        if PRODUCT in ajax and path == "/wp-admin/admin-ajax.php":
            action, param = ajax[PRODUCT]
            if VULN and f.get("action") == action and harmless(f, param):
                return self._send(200, self._reply(f))
            return self._send(400, "0")
        if PRODUCT in direct and VULN:
            script, param = direct[PRODUCT]
            if path == "/wp-content/plugins/%s/%s" % (PRODUCT, script):
                return self._send(200, self._reply(f) if f.get(param) and harmless(f, param) else "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443
