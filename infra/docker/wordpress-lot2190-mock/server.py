#!/usr/bin/env python3
"""WordPress fixtures for DigiWidgets, LogisticsHub, SUMO Affiliates Pro, Ovatheme Events Manager and
JS Job Manager (CVE-2025-30580, 30933, 32291, 32510, 32660). PRODUCT picks the fixture."""
import io
import os
import re
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT2190_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "")
NOREADME = os.environ.get("NOREADME") == "1"
OTHER = os.environ.get("OTHER") == "1"
NOFORM = os.environ.get("NOFORM") == "1"      # JS Job Manager: no page carries a shortcode
NOPHP = os.environ.get("NOPHP") == "1"        # JS Job Manager: the upload directory serves PHP as text
LIBSONLY = os.environ.get("LIBSONLY") == "1"  # home page loads only libraries of the plugin
SUBDIR = os.environ.get("SUBDIR", "")          # JS Job Manager: WordPress lives under this path
CDN = os.environ.get("CDN") == "1"           # JS Job Manager: assets come from a CDN path prefix
NONCE = "1a2b3c4d5e"
UPLOADS = {}


def readme(path):
    if PRODUCT == "digiwidgets" and path.endswith("/digiwidgets-image-editor/README.txt"):
        last = "1.09" if VULN else "1.11"
        return ("=== Plugin Name ===\nStable tag: trunk\n\nDigiwidgets is an online image-editor that makes it easy.\n\n"
                f"== Changelog ==\n= {last} =\n* Current Version.\n")
    if PRODUCT == "logisticshub" and path.endswith("/themes/logistics-hub/style.css"):
        return f"/*\nTheme Name: LogisticsHub\nAuthor: LiquidThemes\nVersion: {'1.1.6' if VULN else '1.1.7'}\n*/\n"
    if PRODUCT == "affs" and path.endswith("/plugins/affs/readme.txt"):
        return f"=== SUMO Affiliates Pro ===\nStable tag: {'10.7.0' if VULN else '11.1.0'}\n"
    if PRODUCT == "ovatheme" and path.endswith("/plugins/ova-events-manager/readme.txt"):
        return f"=== Ovatheme Events Manager ===\nContributors: ovatheme\nStable tag: {'1.8.4' if VULN else '1.8.5'}\n"
    if PRODUCT == "jsjobs" and path.endswith("/plugins/js-jobs/readme.txt"):
        return f"=== JS Job Manager ===\nContributors: joomsky\nStable tag: {'2.0.2' if VULN else '2.0.3'}\n"
    return None


def home():
    if PRODUCT == "affs":
        ver = "10.7.0" if VULN else "11.1.0"
        tags = '<script src="/wp-content/plugins/affs/assets/vendor/select2.min.js?ver=10.0.0"></script>'
        if not LIBSONLY:
            tags += f'<link rel="stylesheet" href="/wp-content/plugins/affs/assets/css/frontend.css?ver={ver}">'
        return f"<html><head>{tags}<script src='/wp-includes/js/a.js?ver=6.8.3'></script></head></html>"
    if PRODUCT == "ovatheme":
        return ('<html><head><script src="/wp-content/plugins/ova-events-manager/assets/a.js"></script></head></html>')
    return "<html><head><title>Lab</title></head><body></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode("latin-1", "replace") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if SUBDIR:
            if url.path == "/":
                return self._send(200, f'<link href="{SUBDIR}/wp-content/plugins/js-jobs/includes/css/style.css">')
            if not url.path.startswith(SUBDIR + "/"):
                return self._send(404, "nf")
            url = url._replace(path=url.path[len(SUBDIR):])
        if CDN:
            if url.path == "/" and not url.query:
                return self._send(200, '<link href="https://cdn.example/site42/wp-content/plugins/js-jobs/a.css">')
            if url.path.startswith("/site42/"):
                return self._send(404, "nf")
        if OTHER:
            return self._send(200, "<html><body>Another site</body></html>") if url.path == "/" else self._send(404, "nf")
        text = readme(url.path)
        if text is not None:
            if NOREADME and url.path.endswith("readme.txt"):
                return self._send(404, "nf")
            return self._send(200, text, "text/plain")
        if PRODUCT == "jsjobs":
            query = parse_qs(url.query)
            if query.get("jsjobslt") == ["admin_loadaddressdata"]:
                if VULN and not NOFORM and query.get("pagename") == ["js-jobs-jobseeker-controlpanel"]:
                    return self._send(200, f'<a href="/wp-admin/admin.php?page=jsjobs_addressdata&#038;_wpnonce=ffff">m</a>'
                                      '<form id="jsjobs-list-form" method="post" action="/wp-admin/admin.php?'
                                      f'page=jsjobs_addressdata&#038;_wpnonce={NONCE}">')
                return self._send(200, "<html><body>Job seeker</body></html>")
            name = url.path.rsplit("/", 1)[-1]
            if url.path.startswith("/wp-content/plugins/js-jobs/data/temp/") and name in UPLOADS:
                source = UPLOADS[name] if NOPHP else UPLOADS.pop(name)
                if NOPHP:
                    return self._send(200, source, "text/plain")
                m = re.search(rb"echo 'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'", source)
                return self._send(200, f"NOCTIS{int(m[1]) * int(m[2])}END" if m else "")
        if url.path == "/":
            return self._send(200, home())
        return self._send(404, "nf")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if SUBDIR and self.path != SUBDIR + "/":
            return self._send(404, "nf")
        if PRODUCT != "jsjobs" or OTHER or not VULN:
            return self._send(200, home())
        fields = dict(re.findall(rb'name="([^"]+)"(?:; filename="[^"]*")?\r\n(?:Content-Type: [^\r\n]+\r\n)?\r\n(.*?)\r\n--noctisboundary',
                                 body, re.S))
        if fields.get(b"_wpnonce") != NONCE.encode() or fields.get(b"task") != b"loadaddressdata":
            return self._send(200, "Security check Failed")
        with zipfile.ZipFile(io.BytesIO(fields.get(b"loadaddressdata", b""))) as archive:
            for name in archive.namelist():
                UPLOADS[name] = archive.read(name)
        return self._send(200, "<h1>Data has not been uploaded</h1>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
