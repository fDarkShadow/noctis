#!/usr/bin/env python3
"""WordPress mock for Advance Guest Post (CVE-2026-118063) and Easy DragDrop File Uploader (CVE-2026-124822).

WP239_MODE: vuln (upload executed, traversal accepted), vuln_php8 (guest post upload dies, as on PHP 8),
vuln_norest (uploader page without nonce), patched (uploader 1.1.10, guest post absent).
Uploads are kept in memory; the two "PHP" and delete handlers only act on what the request itself created.
"""
import json
import os
import re
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WP239_MODE", "patched")
AGP = MODE in ("vuln", "vuln_php8")
EFU_VERSION = "1.1.10" if MODE == "patched" else "1.1.9"
ATTACHMENTS = {}
TEMP = {}


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")).replace("/", "\\/"), "application/json")

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            page = "<html><body>"
            if AGP:
                page += ('<form id="gallery_upload" method="post"><input type="file" name="gallery[]">'
                         '<input type="hidden" id="name_of_nonce_field" name="name_of_nonce_field" value="0a1b2c3d4e" />'
                         "</form><script>function remove_attach(id){ var data = {action: \"remove_attach\", security: '5f6a7b8c9d'} }</script>")
            nonce = "" if MODE == "vuln_norest" else ',"nonce":"1122334455"'
            page += ('<script>window.EasyDragDropUploader = {"labelIdle":"Browse"%s};</script>'
                     '<script src="/wp-content/plugins/easy-file-uploader/dist/main.min.js?ver=%s"></script>'
                     % (nonce, EFU_VERSION))
            return self._send(200, page + "</body></html>")
        if path == "/wp-content/plugins/advance-guest-post/readme.txt" and AGP:
            return self._send(200, "=== Advance Guest Post ===\r\nStable tag: trunk\r\n", "text/plain")
        if path == "/wp-content/plugins/easy-file-uploader/readme.txt":
            return self._send(200, "=== Easy DragDrop File Uploader ===\nStable tag: %s\n" % EFU_VERSION, "text/plain")
        for name, content in ATTACHMENTS.values():
            if path == "/wp-content/uploads/2026/12/" + name:
                m = re.search(r"echo 'NOCTIS'\.\((\d+)\*(\d+)\)", content)
                return self._send(200, "GIF89a" + ("NOCTIS%d" % (int(m[1]) * int(m[2])) if m else ""))
        return self._send(404, "Not found")

    def _form(self, raw):
        fields, files = {}, {}
        boundary = self.headers.get("Content-Type", "").split("boundary=")[-1]
        for part in raw.split("--" + boundary):
            head, _, value = part.partition("\r\n\r\n")
            name = re.search(r'name="([^"]*)"', head)
            if not name:
                continue
            value = value[:-2] if value.endswith("\r\n") else value
            filename = re.search(r'filename="([^"]*)"', head)
            if filename:
                files[name[1]] = (filename[1], value)
            else:
                fields[name[1]] = value
        return fields, files

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("latin-1")
        url = urlsplit(self.path)
        if url.path == "/wp-admin/admin-ajax.php" and AGP:
            if raw.startswith("action=remove_attach"):
                q = {k: v[0] for k, v in parse_qs(raw).items()}
                ok = q.get("security") == "5f6a7b8c9d" and ATTACHMENTS.pop(q.get("id"), None)
                return self._send(200, "1" if ok else "0")
            fields, files = self._form(raw)
            if fields.get("action") != "gallery_action" or fields.get("name_of_nonce_field") != "0a1b2c3d4e":
                return self._send(400, "0")
            if MODE == "vuln_php8":
                return self._send(500, "There has been a critical error on this website.")
            name, content = files.get("gallery[]", ("", ""))
            if not name or not content.startswith("GIF89a"):
                return self._send(200, "null")
            ident = str(len(ATTACHMENTS) + 4)
            ATTACHMENTS[ident] = (name, content)
            host = self.headers.get("Host", "localhost")
            return self._json(200, [{"id": int(ident), "url": "http://%s/wp-content/uploads/2026/12/%s" % (host, name)}])
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if route == "/easy-file-uploader/v1/upload" and self.headers.get("X-WP-Nonce") == "1122334455":
            _, files = self._form(raw)
            name = next(iter(files.values()), ("", ""))[0]
            if not name:
                return self._json(400, {"success": False})
            ident = str(uuid.uuid4())
            TEMP[ident] = name
            return self._json(200, {"success": True, "file_id": "%s/%s" % (ident, name)})
        return self._send(404, "Not found")

    def do_DELETE(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("latin-1")
        route = parse_qs(urlsplit(self.path).query).get("rest_route", [""])[0]
        if route != "/easy-file-uploader/v1/delete" or self.headers.get("X-WP-Nonce") != "1122334455":
            return self._send(404, "Not found")
        if ".." in raw and MODE == "patched":
            return self._json(400, {"success": False, "error": "Invalid file ID format."})
        parts = raw.split("/")
        ident = parts[-2] if len(parts) >= 2 else ""
        if TEMP.pop(ident, None) is None:
            return self._json(400, {"success": False, "error": "Failed to delete files."})
        return self._json(200, {"success": True, "message": "Files deleted successfully."})


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
