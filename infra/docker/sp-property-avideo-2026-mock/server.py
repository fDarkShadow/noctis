#!/usr/bin/env python3
"""Mock for CVE-2026-15019, -77807, -78082, -81800 (WordPress/Joomla) and -88876 (AVideo).

LOT166_MODE: vuln, patched, other (a product that answers 200 with the same text everywhere),
passwd (answers every request with a group file, a catch-all file server).
LOT166_NO_PRODUCT=1: the shop has no free product (Direct Download: version branch only).
LOT166_NO_WPML=1: netreviews without WPML mode (version branch only).
LOT166_NO_PROTECTED=1: AVideo without any protected video (version branch only).
"""
import base64
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT166_MODE", "patched")
VULN = MODE == "vuln"
NO_PRODUCT = os.environ.get("LOT166_NO_PRODUCT") == "1"
NO_WPML = os.environ.get("LOT166_NO_WPML") == "1"
NO_PROTECTED = os.environ.get("LOT166_NO_PROTECTED") == "1"
GROUP = "root:x:0:\ndaemon:x:1:\nbin:x:2:\n"
README = {
    "direct-download-for-woocommerce": ("Direct Download for WooCommerce", "1.19", "1.20"),
    "acymailing": ("AcyMailing - An Ultimate Newsletter Plugin and Marketing Automation Solution", "11.0.4", "11.0.5"),
    "netreviews": ("Verified Reviews (Avis Vérifiés)", "2.4.6", "2.4.7"),
}
MANIFEST = ('<?xml version="1.0" encoding="utf-8"?>\n<extension type="component" method="upgrade">\n'
            "  <name>SP Property</name>\n  <version>{}</version>\n</extension>\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _download(self, file_id):
        try:
            product, path = base64.b64decode(file_id).decode().split("|", 1)
        except ValueError:
            return self._send(500, "Invalid file")
        if NO_PRODUCT or product != "10":
            return self._send(500, "This product is not available for direct download.")
        if os.path.dirname(path) == "/etc" or os.path.basename(path) == "passwd":
            return self._send(500, "This URL is not valid.")
        if VULN and path == "/etc/./group":
            return self._send(200, GROUP, "application/force-download",
                              [("Content-Disposition", 'attachment; filename="group";')])
        return self._send(404, "File not found")

    def _netreviews(self, form):
        reply = {"return": 2}
        try:
            message = json.loads(base64.b64decode(form["message"][0]))
            lang, wanted, value = message["lang_code"], message["idWebsite"], None
            match = re.search(r"' UNION SELECT (\d+)\*(\d+)-- -$", lang)
            if NO_WPML:
                reply = {"return": 3}
            else:
                if VULN and match:
                    value = str(int(match.group(1)) * int(match.group(2)))
                reply = {"return": 3} if value is None else {"return": 5 if wanted == value else 4}
        except (KeyError, ValueError):
            pass
        reply["query"] = "check_data"
        data = base64.urlsafe_b64encode(json.dumps(reply, separators=(",", ":")).encode()).decode()
        return self._send(200, f"#netreviews-start#{data}#netreviews-end#")

    def _avideo(self, path, query):
        version = "29.0" if VULN else "30.2"
        if path == "/view/about.php":
            return self._send(200, "<title>About &middot; AVideo</title><footer>Powered by AVideo \u00ae "
                                   f"Platform v{version}</footer>")
        video = query.get("videos_id", [""])[0]
        protected = video == "3" and not NO_PROTECTED
        source = f'<source src="http://mock/videos/v{video}/v{video}.mp4" type="video/mp4">'
        if path == "/view/modeYoutube.php":
            if protected:
                return self._send(200, '<title>Confirm Password &middot; AVideo</title>'
                                       '<input id="video_password" name="video_password" type="password">')
            return self._send(200, f"<video>{source}</video>")
        body = "<h1>video</h1><video controls>"
        if video in ("1", "2", "3") and (VULN or not protected):
            body += source
        return self._send(200, body + "</video>")

    def _handle(self, form):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        path = url.path
        if MODE == "passwd":
            return self._send(200, GROUP, "application/force-download")
        if MODE == "other":
            return self._send(200, "<html><title>Welcome</title><body>It works</body></html>")
        match = re.fullmatch(r"/wp-content/plugins/([a-z-]+)/readme\.txt", path)
        if match and match.group(1) in README:
            name, old, new = README[match.group(1)]
            release = old if VULN else new
            return self._send(200, f"=== {name} ===\nStable tag: {release}\n\n== Changelog ==\n\n"
                                   f"Version {release} / 22/09/2025\n- Fix\n", "text/plain; charset=utf-8")
        if path == "/administrator/components/com_spproperty/spproperty.xml":
            return self._send(200, MANIFEST.format("4.1.3" if VULN else "4.1.4"), "application/xml")
        if path == "/" and query.get("netreviews-plugin") == ["api"]:
            return self._netreviews(form)
        if path == "/" and query.get("rest_route") == ["/wc/store/v1/products"]:
            products = [] if NO_PRODUCT else [{"id": 10, "name": "Free ebook", "slug": "free-ebook", "parent": 0}]
            return self._send(200, json.dumps(products, separators=(",", ":")), "application/json")
        if path == "/" and query.get("directdownloadwc_action") == ["download"]:
            return self._download(query.get("file_id", [""])[0])
        if path in ("/view/about.php", "/view/modeYoutube.php", "/plugin/PlayerSkins/seo.php"):
            return self._avideo(path, query)
        return self._send(404, "Not found")

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._handle(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
