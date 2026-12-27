#!/usr/bin/env python3
"""WordPress plugin mock for the file upload checks of CVE-2024-50531 / 51788 / 51789 / 51790.

LOT_PLUGIN: rsvp | novel | classify | hb. LOT_MODE: vuln | patched.
LOT_VARIANT: other-product (same paths, another readme), no-exec (upload kept, PHP served as text).
The "PHP" is never run: only the probe's own shape (echo 'NOCTIS'.(a*b).'END') is evaluated.
"""
import base64
import email
import json
import os
import re
import time
from email import policy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PLUGIN = os.environ.get("LOT_PLUGIN", "rsvp")
VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT_VARIANT", "")

PLUGINS = {
    "rsvp": ("rsvpmaker-for-toastmasters", "RSVPMaker for Toastmasters", "6.2.4", "6.2.5"),
    "novel": ("noveldesign-store-directory", "The Novel Design Store Directory", "4.3.0", "4.3.1"),
    "classify": ("image-classify", "Image Classify", "1.0.0", "1.0.1"),
    "hb": ("hb-audio-gallery", "HB AUDIO GALLERY", "3.0", "3.1"),
}
SLUG, TITLE, OLD, NEW = PLUGINS[PLUGIN]
NONCE = "0a1b2c3d4e"
FILES = {}
SHAPE = re.compile(r"<\?php echo 'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'; @unlink\(__FILE__\); \?>")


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

    def do_GET(self):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        if path == f"/wp-content/plugins/{SLUG}/readme.txt":
            title = "Some Other Plugin" if VARIANT == "other-product" else TITLE
            version = OLD if VULN else NEW
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")
        if path in FILES:
            content = FILES[path]
            match = SHAPE.search(content)
            if match and VARIANT != "no-exec":
                del FILES[path]  # the probe unlinks itself
                return self._send(200, content[: match.start()] + f"NOCTIS{int(match[1]) * int(match[2])}END")
            return self._send(200, content, "text/plain")
        if PLUGIN == "classify" and query.get("rest_route") == ["/wp/v2/pages"]:
            block = f'<div class="image-classify-cont" data-nonce= "{NONCE}" ></div>'
            return self._send(200, json.dumps([{"content": {"rendered": block}}]), "application/json")
        return self._send(404, "Not found")

    def _store(self, path, content):
        FILES[path] = content

    def _form(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        ctype = self.headers.get("Content-Type", "")
        if ctype.startswith("multipart/"):
            msg = email.message_from_bytes(b"Content-Type: " + ctype.encode() + b"\r\n\r\n" + raw, policy=policy.HTTP)
            fields, files = {}, {}
            for part in msg.iter_parts():
                name = part.get_param("name", header="content-disposition")
                data = part.get_payload(decode=True).decode("latin-1")
                if part.get_filename():
                    files[name] = (part.get_filename(), data)
                else:
                    fields[name] = data
            return fields, files
        return {k: v[0] for k, v in parse_qs(raw.decode("latin-1")).items()}, {}

    def do_POST(self):
        url = urlsplit(self.path)
        fields, files = self._form()
        now = int(time.time())
        month = time.strftime("%Y/%m", time.gmtime(now))
        host = self.headers.get("Host", "localhost")
        if PLUGIN == "rsvp" and parse_qs(url.query).get("rest_route") == ["/rsvptm/v1/timerimage"]:
            name, data = files.get("colorimage", ("", ""))
            if not VULN:
                return self._send(401, json.dumps({"code": "rest_forbidden"}), "application/json")
            if not data.startswith("GIF89a"):
                return self._send(200, json.dumps({"error": "File is not an image."}), "application/json")
            stored = f"{fields.get('slug', '')}_{fields.get('color', '')}_{now}.{name.rsplit('.', 1)[-1]}"
            path = f"/wp-content/uploads/{month}/{stored}"
            self._store(path, data)
            body = json.dumps({"file": stored, "url": f"http://{host}{path}"}).replace("/", "\\/")
            return self._send(200, body, "application/json")
        if PLUGIN == "hb" and url.path == "/wp-content/plugins/hb-audio-gallery/lib/upload_picture.php":
            name, data = files.get("picture", ("", ""))
            if not VULN or not name:
                return self._send(200, "")
            path = f"/wp-content/uploads/hb-audio-gallery/images/{now}_{name}"
            self._store(path, data)
            return self._send(200, f"<script>window.top.window.completeUpload(,'http://{host}{path}',0);</script>")
        if PLUGIN == "classify" and url.path == "/wp-admin/admin-ajax.php":
            if fields.get("nonce") != NONCE:
                return self._send(403, "-1")
            ext = fields.get("ext", "")
            if VULN and ext == "php":
                self._store(f"/wp-content/uploads/{month}/{now + 4}.php"  # named after a slow WordPress boot
                            , base64.b64decode(fields["blob"]).decode("latin-1"))
            elif not VULN and ext not in ("jpg", "png", "gif"):
                return self._send(200, "Image could not be uploaded")
            return self._send(200, "Image sucessfully uploaded")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
