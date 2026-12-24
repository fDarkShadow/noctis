#!/usr/bin/env python3
"""HT Contact Form mock (CVE-2025-7340, CVE-2025-7341, CVE-2025-7360).
HTCF_MODE: vuln (2.2.1), patched (2.2.2), other (another plugin), noexec (2.2.1, PHP not executed in uploads),
catchall (2.2.2 readme, confirms every deletion)."""
import json, os, re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("HTCF_MODE", "patched")


NONCE = "0f1e2d3c4b"
FILES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")).replace("/", "\\/"), "application/json")

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    def do_GET(self):
        path = urlsplit(self.path).path
        prefix = "/wp-content/uploads/ht_form/temp/"
        if path == "/wp-content/plugins/ht-contactform/readme.txt" and MODE != "other":
            version = "2.2.1" if MODE in ("vuln", "noexec") else "2.2.2"
            self._send(200, "=== HT Contact Form Widget For Elementor Page Builder & Gutenberg Blocks & Form Builder. ===\nStable tag: %s\n" % version, "text/plain")
        elif path == "/" and MODE != "other":
            self._send(200, '<html><head><link href="/wp-content/plugins/ht-contactform/assets/css/form.css"></head><body><form class="ht-form"></form>'
                            '<script>var ht_form = {"ajaxurl":"/wp-admin/admin-ajax.php","nonce":"%s","rest_url":"/wp-json/","rest_nonce":"1111111111"};</script></body></html>' % NONCE)
        elif path.startswith(prefix) and path[len(prefix):] in FILES:
            name = path[len(prefix):]
            content = FILES[name]
            if name.endswith(".php") and MODE == "vuln" and "(7919*6007)" in content:
                del FILES[name]
                self._send(200, "NOCTIS-%d-END" % (7919 * 6007))
            else:
                self._send(200, content, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self._body()
        ctype = self.headers.get("Content-Type", "")
        fields, upload = {}, None
        if ctype.startswith("multipart/form-data"):
            for part in body.split("--" + ctype.split("boundary=")[1]):
                head, sep, value = part.partition("\r\n\r\n")
                name = re.search(r'name="([^"]*)"', head)
                if not sep or not name:
                    continue
                value = value[:-2]
                filename = re.search(r'filename="([^"]*)"', head)
                if filename:
                    upload = (filename.group(1), value)
                else:
                    fields[name.group(1)] = value
        else:
            fields = {k: v[0] for k, v in parse_qs(body).items()}
        action = fields.get("action", "")
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or MODE == "other" or not action.startswith("ht_form_temp_file_"):
            self._send(400, "0")
        elif fields.get("_wpnonce") != NONCE:
            self._send(403, "-1")
        elif action == "ht_form_temp_file_upload" and upload:
            name, content = upload
            if MODE in ("patched", "catchall") and name.endswith(".php"):
                self._json(200, {"success": False, "data": "Invalid file type."})
                return
            file_id = "6b2c7c12bba0c-" + os.path.basename(name)
            FILES[file_id] = content
            self._json(200, {"success": True, "data": {"file_id": file_id, "file_name": name, "file_size": len(content)}})
        else:
            file_id = fields.get("ht_form_file_id", "")
            if MODE == "catchall":
                self._json(200, {"success": True})
                return
            if MODE in ("vuln", "noexec") and file_id.startswith("../temp/"):
                file_id = file_id[len("../temp/"):]
            if FILES.pop(file_id, None) is None:
                self._json(200, {"success": False, "data": "Failed to delete file"})
            else:
                self._json(200, {"success": True})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
