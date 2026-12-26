#!/usr/bin/env python3
"""Easy CSV Importer mock (CVE-2024-52372): 7.0.0; patched is an imagined 7.0.1 that refuses the upload.

CSV_MODE: vuln, patched, other (another plugin). CSV_PHP=off: stored files are served as text.
No PHP is executed: a stored file that prints "NOCTIS".(a*b) answers with the result and is removed.
"""
import datetime
import email
import email.policy
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CSV_MODE", "patched")
VULN = MODE == "vuln"
RUN_PHP = os.environ.get("CSV_PHP", "on") != "off"
FILES = {}


def month_dir():
    now = datetime.datetime.now(datetime.timezone.utc)
    return "/wp-content/uploads/%04d/%02d/" % (now.year, now.month)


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

    def _form(self):
        """(fields, files) of a urlencoded or multipart body; files: name -> (filename, type, content)."""
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        ct = self.headers.get("Content-Type", "")
        if not ct.startswith("multipart/"):
            return {k: v[0] for k, v in parse_qs(raw.decode("utf-8", "replace")).items()}, {}
        msg = email.message_from_bytes(b"Content-Type: " + ct.encode() + b"\r\n\r\n" + raw, policy=email.policy.HTTP)
        fields, files = {}, {}
        for part in msg.iter_parts():
            name = part.get_param("name", header="content-disposition")
            content = part.get_payload(decode=True).decode("utf-8", "replace")
            if part.get_filename() is None:
                fields[name] = content
            else:
                files[name] = (part.get_filename(), part.get_content_type(), content)
        return fields, files

    def _stored(self, path):
        content = FILES.get(path)
        if content is None:
            return self._send(404, "Not found", "text/plain")
        code = re.search(r'<\?php echo "NOCTIS"\.\((\d+)\*(\d+)\); @unlink\(__FILE__\);\?>', content)
        if RUN_PHP and code:
            del FILES[path]
            return self._send(200, "NOCTIS%d%s" % (int(code[1]) * int(code[2]), content[code.end():]))
        self._send(200, content, "text/plain")

    def do_GET(self):
        u = urlsplit(self.path)
        path, query = u.path, parse_qs(u.query)

        if path == "/wp-content/plugins/easy-csv-importer/readme.txt":
            tags = "gallery" if MODE == "other" else "data import,csv import,Easy CSV Importer"
            version = "7.0.1" if MODE == "patched" else "7.0.0"
            return self._send(200, "=== Plugin Name ===\nTags: %s\nStable tag: %s\n" % (tags, version), "text/plain")
        self._stored(path)

    def do_POST(self):
        u = urlsplit(self.path)
        path, query = u.path, parse_qs(u.query)
        fields, files = self._form()

        if path != "/wp-admin/admin-post.php" or "easycsvimporter" not in query.get("page", [""])[0]:
            return self._send(404, "Not found", "text/plain")
        if VULN and fields.get("ecsvi_post_uploadcsvfile") and "file" in files and ".csv" in files["file"][0]:
            FILES["/wp-content/easycsvimportercontent/" + files["file"][0]] = files["file"][2]
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
