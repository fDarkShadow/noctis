#!/usr/bin/env python3
"""Audio Record mock (CVE-2024-51792). patched: the plugin is deactivated (readme still served, action unknown).

AUDIO_AJAX=catchall: every admin-ajax action answers 200 with an empty body.

AUDIO_MODE: vuln, patched, other (another plugin). AUDIO_PHP=off: stored files are served as text.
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

MODE = os.environ.get("AUDIO_MODE", "patched")
VULN = MODE == "vuln"
RUN_PHP = os.environ.get("AUDIO_PHP", "on") != "off"
FILES = {}
TITLES = []
CATCHALL = os.environ.get("AUDIO_AJAX") == "catchall"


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

        if path == "/wp-content/plugins/audio-record/readme.txt":
            title = "Audio Player" if MODE == "other" else "Audio record"
            return self._send(200, "=== Plugin Name ===\nPlugin Name: %s\nStable tag: 1.0\n" % title, "text/plain")
        if path == "/" and query.get("post_type") == ["audiorecord"] and VULN:
            items = "".join("<item><title>%s</title></item>" % t for t in TITLES)
            return self._send(200, "<rss><channel>%s</channel></rss>" % items, "application/rss+xml")
        self._stored(path)

    def do_POST(self):
        u = urlsplit(self.path)
        path, query = u.path, parse_qs(u.query)
        fields, files = self._form()

        if path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found", "text/plain")
        if CATCHALL:
            return self._send(200, "")
        if not VULN or fields.get("action") != "save_record":
            return self._send(400, "0")
        if "audio-blob" not in files:
            return self._send(200, "")
        title = "6b30312666f3f_" + fields.get("audio-filename", "")
        TITLES.append(title)
        FILES[month_dir() + title] = files["audio-blob"][2]
        self._send(200, "1")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
