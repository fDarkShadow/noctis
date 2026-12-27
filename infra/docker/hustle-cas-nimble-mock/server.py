#!/usr/bin/env python3
"""Version files and unauthenticated fetch scripts of the lot 4191 WordPress plugins and theme.

MODE: vuln or patched. PRODUCT: wordpress-popup, cas, nimble-portfolio or "other" (another product's version
file under every slug). BEHAVIOR: echo (the fetch script reflects its parameter), blocked (version file
present, fetch scripts refused), nodata (data: addresses return nothing, http:// is still fetched),
download (CAS: only download.php?path= exists, style.css header lines start with " * ").
"""
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_to_bytes, urlsplit
from mocklib import serve

VULN = os.environ.get("LOT4191_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "")
BEHAVIOR = os.environ.get("BEHAVIOR", "")

NIMBLE = "/wp-content/plugins/nimble-portfolio"
CAS = "/wp-content/themes/cas"
# slug -> (version file, header, vulnerable version, fixed version)
PRODUCTS = {
    "wordpress-popup": ("/wp-content/plugins/wordpress-popup/readme.txt",
                        "=== Hustle - Email Marketing, Lead Generation, Optins, Popups ===\nStable tag: %s\n",
                        "7.8.3", "7.8.4"),
    "cas": (CAS + "/style.css", "/*\nTheme Name: CAS\nVersion: %s\n*/\n", "1.0.0", "1.0.1"),
    "nimble-portfolio": (NIMBLE + "/readme.txt",
                         "=== Wordpress Picture / Portfolio / Media Gallery ===\nStable tag: %s\n",
                         "3.0.1", "3.0.2"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _fetch(self, url, ct):
        if url.startswith("data://text/plain,") and BEHAVIOR != "nodata":
            return self._send(200, unquote_to_bytes(url.split(",", 1)[1]), ct)
        if url.startswith("http://"):
            try:
                with urllib.request.urlopen(url, timeout=5) as r:
                    return self._send(200, r.read(4096), ct)
            except OSError:
                pass
        return self._send(200, "", ct)

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        query = {k: v[0] for k, v in parse_qs(parts.query).items()}
        for slug, (vfile, header, old, new) in PRODUCTS.items():
            if path != vfile:
                continue
            if PRODUCT == "other":
                return self._send(200, "=== Another product ===\nTheme Name: Another\nStable tag: 1.0.0\nVersion: 1.0.0\n",
                                  "text/plain")
            if PRODUCT == slug:
                text = header % (old if VULN else new)
                if BEHAVIOR == "download":
                    text = text.replace("\nTheme Name", "\n * Theme Name").replace("\nVersion", "\n * Version")
                return self._send(200, text, "text/plain")
        param = None
        if PRODUCT == "nimble-portfolio" and path == NIMBLE + "/includes/prettyphoto/download-image.php":
            param = "img"
        if PRODUCT == "cas" and path == CAS + "/get_remote_data.php" and BEHAVIOR != "download":
            param = "url"
        if PRODUCT == "cas" and path == CAS + "/download.php" and BEHAVIOR == "download":
            param = "path"
        if param and BEHAVIOR != "blocked":
            value = query.get(param, "")
            if BEHAVIOR == "echo":
                return self._send(200, value, "image/png")
            if VULN:
                return self._fetch(value, "image/png")
            return self._send(403, "Forbidden")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
