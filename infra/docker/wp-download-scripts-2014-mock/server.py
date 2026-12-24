#!/usr/bin/env python3
"""WordPress download scripts: NativeChurch, ChurcHope, Google MP3, TinyMCE Gallery."""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

# vuln | patched | catchall (passwd for every download) | version-only (old
# theme, download script blocked) | other (another product)
MODE = os.environ.get("WPDL_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n"
FILES = {"/etc/passwd": PASSWD}

THEMES = {"NativeChurch": ("NativeChurch", "1.6", "1.6.2", "download/download.php"),
          "churchope": ("ChurcHope", "2.1", "2.2", "lib/downloadlink.php")}
PLUGINS = {"google-mp3-audio-player": ("=== CodeArt - Google MP3 Player ===\nStable tag: 3.0.0\n",
                                       "direct_download.php", "file"),
           "tinymce-thumbnail-gallery": ("=== Tinymce Thumbnail Gallery ===\nStable tag: 3.0\n",
                                         "php/download-image.php", "href")}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _download(self, script_dir, value):
        if MODE == "catchall":
            return self._send(200, PASSWD, "application/octet-stream")
        if MODE != "vuln":
            return self._send(403, "Access denied!")
        target = posixpath.normpath(posixpath.join(script_dir, value))
        self._send(200, FILES.get(target, ""), "application/octet-stream")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        parts = url.path.split("/", 4)
        if MODE == "other" or len(parts) != 5 or parts[1] != "wp-content":
            return self._send(404, "Not Found")
        kind, slug, rest = parts[2:]
        if kind == "themes" and slug in THEMES:
            name, old, fixed, script = THEMES[slug]
            if rest == "style.css":
                version = fixed if MODE == "patched" else old
                return self._send(200, "/*\nTheme Name: %s\nVersion: %s\n*/\n" % (name, version), "text/css")
            if rest == script:
                return self._download("/var/www/html" + url.path.rsplit("/", 1)[0], query.get("file", [""])[0])
        if kind == "plugins" and slug in PLUGINS:
            readme, script, param = PLUGINS[slug]
            if rest == "readme.txt":
                return self._send(200, readme, "text/plain")
            if rest == script:
                return self._download("/var/www/html" + url.path.rsplit("/", 1)[0], query.get(param, [""])[0])
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
