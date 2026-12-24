#!/usr/bin/env python3
"""Lot 2425 WordPress mock: MOCK_PRODUCT picks the product, MOCK_MODE vuln|patched|other.

cleantalk keeps the PHP file of a posted ZIP under uploads/YYYY/MM/spbct_<time>/ (vuln) and "runs" it once.
"""
import io
import os
import re
import time
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "cleantalk")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
SOURCE = os.environ.get("MOCK_SOURCE", "readme")   # adifier: readme | assets | libs
NOKEY = os.environ.get("MOCK_NOKEY", "") == "1"    # cleantalk without an access key: no scan
NOEXEC = os.environ.get("MOCK_NOEXEC", "") == "1"  # PHP is served as text
STORED = {}

VERSIONS = {
    "cleantalk": {"vuln": "2.149", "patched": "2.150"},
    "adifier": {"vuln": "3.1.7", "patched": "3.1.8"},
    "realestate7": {"vuln": "3.5.1", "patched": "3.5.2"},
    "cozystay": {"vuln": "1.7.0", "patched": "1.7.1"},
    "tinysalt": {"vuln": "3.9.0", "patched": "3.9.1"},
}
THEMES = {"realestate7": ("realestate-7", "WP Pro Real Estate 7"), "cozystay": ("cozystay", "CozyStay"),
          "tinysalt": ("tinysalt", "TinySalt")}


def version():
    return VERSIONS[PRODUCT].get(MODE, VERSIONS[PRODUCT]["vuln"])


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if not path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = path[len(PREFIX):]
        if path == "/":
            return self._send(200, self.home())
        if MODE == "other":
            return self._send(404, "Not found")
        if PRODUCT in THEMES and path == "/wp-content/themes/%s/style.css" % THEMES[PRODUCT][0]:
            return self._send(200, "/*\nTheme Name: %s\nVersion: %s\n*/\n" % (THEMES[PRODUCT][1], version()), "text/css")
        if PRODUCT == "cleantalk" and path == "/wp-content/plugins/security-malware-firewall/readme.txt":
            return self._send(200, "\ufeff=== Security & Malware scan by CleanTalk ===\nStable tag: %s\n" % version(), "text/plain")
        if PRODUCT == "adifier" and SOURCE == "readme" and path == "/wp-content/plugins/adifier-system/readme.txt":
            return self._send(200, "=== Adifier System ===\nStable tag: %s\n" % version(), "text/plain")
        if path in STORED:
            php = STORED[path]
            if NOEXEC:
                return self._send(200, php, "text/plain")
            del STORED[path]  # the real file deletes itself when it runs
            m = re.search(rb"'NOCTIS'\.\((\d+)\+(\d+)\)\.'END'", php)
            return self._send(200, "NOCTIS%dEND" % (int(m.group(1)) + int(m.group(2))) if m else "")
        return self._send(404, "Not found")

    def home(self):
        links = '<meta name="generator" content="WordPress 6.7.1">'
        links += '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'
        if PRODUCT == "adifier" and MODE != "other" and SOURCE in ("assets", "libs"):
            base = PREFIX + "/wp-content/plugins/adifier-system/assets/js/"
            # a bundled library carries its own version and must not be taken for the plugin's
            links += '<script src="%sselect2.min.js?ver=1.0.0"></script>' % base
            if SOURCE == "assets":
                links += '<script src="%sadifier-system.js?ver=%s"></script>' % (base, version())
        return "<html><head>%s</head><body>blog</body></html>" % links

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        data = self.rfile.read(length)
        path = self.path.split("?")[0]
        if (PRODUCT != "cleantalk" or MODE == "other" or path != PREFIX + "/wp-admin/admin-post.php"
                or "wordpress_logged_in" not in self.headers.get("Cookie", "")):
            return self._send(404, "Not found")
        start = data.find(b"PK\x03\x04")
        end = data.rfind(b"PK\x05\x06")
        if MODE == "vuln" and not NOKEY and start >= 0 and end > start:
            z = zipfile.ZipFile(io.BytesIO(data[start:end + 22]))
            names = z.namelist()
            # unzip_file stops on a file whose name is also a folder, keeping what it already wrote
            if "d" in names and "d/e" in names:
                folder = "/wp-content/uploads/%s/spbct_%d" % (time.strftime("%Y/%m", time.gmtime()), int(time.time()))
                for n in names:
                    if n.endswith(".php"):
                        STORED[folder + "/" + n] = z.read(n)
        return self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
