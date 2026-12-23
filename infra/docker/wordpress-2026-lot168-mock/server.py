#!/usr/bin/env python3
# WordPress mock for CVE-2026-80491 (SAMO Forms), 84047 (Album Cover Finder), 81402 (DS Ad Rotator)
# and 84171 (WP images upload on piclect).
#   WP_MODE=vuln    : the four plugins behave like their affected releases.
#   WP_MODE=patched : newer readme versions, injections inert, uploads refused.
#   WP_MODE=catchall: not WordPress; echoes request values and serves uploads back nowhere.
#   WP_NOEXEC=1     : uploads are stored but served as text.
#   WP_NOLIST=1     : wp-content/banners/ is not listed.
#   WP_PICLECT_NOKEY=1 : piclect has no API key saved.
#   WP_NOSQL=1      : SQL injections do not execute (affected version only).
import os
import re
import time
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("WP_MODE", "patched")
VULN = MODE == "vuln"
NOEXEC = os.environ.get("WP_NOEXEC") == "1"
NOLIST = os.environ.get("WP_NOLIST") == "1"
NOKEY = os.environ.get("WP_PICLECT_NOKEY") == "1"
NOSQL = os.environ.get("WP_NOSQL") == "1"
FILES = {}

PLUGINS = {
    "samo-forms": ("SAMO Forms", "1.0.0", "1.0.1"),
    "album-cover-finder": ("Album Cover Finder", "0.7.0", "0.8.0"),
    "ds-adrotator": ("Plugin Name", "0.8", "0.9"),
    "wp-images-upload-on-piclect": ("WP images upload on piclect", "1.0", "1.1"),
}
PHP = re.compile(rb"<\?php echo 'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'; @unlink\(__FILE__\); \?>")
PICLECT_TEMP = "/wp-content/plugins/wp-images-upload-on-piclect/temp/"
BANNERS = "/wp-content/banners/"


def multipart(ctype, body):
    m = re.search(r'boundary="?([^";]+)"?', ctype or "")
    parts = {}
    if not m:
        return parts
    for part in body.split(b"--" + m.group(1).encode()):
        head, sep, content = part.partition(b"\r\n\r\n")
        n = re.search(rb'name="([^"]*)"(?:;\s*filename="([^"]*)")?', head)
        if sep and n:
            if content.endswith(b"\r\n"):
                content = content[:-2]
            parts[n.group(1).decode()] = (os.path.basename((n.group(2) or b"").decode()), content)
    return parts


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _stored(self, path):
        data = FILES.get(path)
        if data is None:
            return self._send(404, "Not Found")
        m = PHP.fullmatch(data.strip())
        if m and not NOEXEC:
            FILES.pop(path)
            return self._send(200, "NOCTIS%dEND" % (int(m.group(1)) * int(m.group(2))))
        self._send(200, data, "text/plain")

    def do_GET(self):
        url = urlsplit(self.path)
        path, q = url.path, parse_qs(url.query)
        if MODE == "catchall":
            return self._send(200, "<html>" + self.path + "</html>")
        m = re.fullmatch(r"/wp-content/plugins/([^/]+)/readme\.txt", path)
        if m and m.group(1) in PLUGINS:
            title, old, new = PLUGINS[m.group(1)]
            extra = "\nPlugin DS AdRotator allows you to store banners.\n" if m.group(1) == "ds-adrotator" else ""
            return self._send(200, "=== %s ===\nStable tag: %s\n%s" % (title, old if VULN else new, extra), "text/plain")
        if path == "/wp-admin/admin-ajax.php" and q.get("action") == ["SAMOView"]:
            inj = q.get("SAMOFormView", [""])[0]
            m = re.search(r"CONCAT\(0x4e4f43544953,(\d+)\*(\d+)\)", inj)
            title = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2))) if VULN and not NOSQL and m else ""
            return self._send(200, '{"status":200,"message":"<h1>%s<\\/h1> <hr \\/> "}' % title)
        if path == BANNERS:
            if NOLIST:
                return self._send(403, "Forbidden")
            links = "".join('<a href="%s">%s</a>\n' % (p[len(BANNERS):], p[len(BANNERS):])
                            for p in FILES if p.startswith(BANNERS))
            return self._send(200, "<html><title>Index of /wp-content/banners</title><h1>Index of /wp-content/banners</h1>\n" + links)
        if path.startswith(BANNERS) or path.startswith(PICLECT_TEMP):
            return self._stored(path)
        self._send(404, "Not Found")

    def do_POST(self):
        url = urlsplit(self.path)
        path, q = url.path, parse_qs(url.query)
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length else b""
        ctype = self.headers.get("Content-Type", "")
        if MODE == "catchall":
            return self._send(200, "<html>" + body.decode("latin-1") + "</html>")
        if path == "/wp-admin/admin-ajax.php":
            form = parse_qs(body.decode("latin-1"))
            if form.get("action") == ["and_action"]:
                m = re.search(r"SLEEP\((\d+)\)", form.get("detachattachment", [""])[0])
                if VULN and not NOSQL and m:
                    time.sleep(min(int(m.group(1)), 8))
                return self._send(200, "")
            return self._send(400, "0")
        parts = multipart(ctype, body)
        if path == "/wp-admin/admin-post.php" and "rotator_banner_submit" in parts and "banner_file" in parts:
            if VULN:
                name, data = parts["banner_file"]
                FILES[BANNERS + "Ab3dE9" + name] = data
            return self._send(302, "")
        if path == "/" and q.get("kuaza_piclect_upload_progress") == ["1"]:
            if NOKEY:
                return self._send(200, "Please enter Site KEY and Site Secret code")
            if VULN and "ImageFile" in parts:
                name, data = parts["ImageFile"]
                FILES[PICLECT_TEMP + name] = data
                return self._send(200, "")
            return self._send(200, "Null")
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
