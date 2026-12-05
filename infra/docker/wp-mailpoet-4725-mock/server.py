#!/usr/bin/env python3
"""MailPoet Newsletters (wysija-newsletters) mock — CVE-2014-4725.

The plugin's back-end controller runs on admin_init, which admin-post.php fires for
unauthenticated visitors, so POST admin-post.php?page=wysija_campaigns&action=themes
with action=themeupload installs an uploaded theme zip into
wp-content/uploads/wysija/themes/<folder>/ without any login.

Modes (MAILPOET_MODE):
  vuln         2.6.6 — no capability check at all
  vuln_267     2.6.7 — capability check reads $_REQUEST['page'], so a POST "page"
               value that does not start with "wysija_" skips it
  vuln_noexec  2.6.6, but PHP does not run under uploads/ (the file is served as text)
  patched      2.6.8 — the check reads $_GET['page'] and dies for visitors
"""
import io
import os
import re
import time
import zipfile
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MAILPOET_MODE", "patched")
VERSION = {"vuln": "2.6.6", "vuln_noexec": "2.6.6", "vuln_267": "2.6.7"}.get(MODE, "2.6.8")

README = (
    "=== MailPoet Newsletters ===\n"
    "Contributors: wysija, kgjerstad, benheu, JoN1oP, badshark, tung-wysija, bordoni\n"
    "Tags: newsletter, newsletters, wysija, newsletter signup, newsletter widget\n"
    "Requires at least: 3.3\n"
    "Tested up to: 3.9\n"
    f"Stable tag: {VERSION}\n"
    "Send newsletters, post notifications or autoresponders from WordPress easily, and beautifully.\n"
)

# uploads/wysija/themes/<folder>/<file> -> bytes
THEMES = {}

# Only the arithmetic echo used by the scanner probe is "executed".
PHP_ECHO = re.compile(
    rb"echo\s+'([A-Za-z0-9]*)'\.\(\(int\)\$_GET\['a'\]\+\(int\)\$_GET\['b'\]\)\.'([A-Za-z0-9]*)'"
)


def parse_multipart(ctype, body):
    msg = BytesParser(policy=HTTP).parsebytes(
        b"Content-Type: " + ctype.encode() + b"\r\n\r\n" + body
    )
    fields, files = {}, {}
    if not msg.is_multipart():
        return fields, files
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if not name:
            continue
        data = part.get_payload(decode=True) or b""
        if part.get_filename() is not None:
            files[name] = data
        else:
            fields[name] = data.decode("latin-1")
    return fields, files


def install_theme(zdata):
    """themes helper installTheme(): one folder holding style.css."""
    try:
        z = zipfile.ZipFile(io.BytesIO(zdata))
    except zipfile.BadZipFile:
        return False
    names = [n for n in z.namelist() if not n.endswith("/")]
    tops = {n.split("/", 1)[0] for n in names}
    if len(tops) != 1 or any("/" not in n for n in names):
        return False
    top = tops.pop()
    if f"{top}/style.css" not in names:
        return False
    for n in names:
        THEMES[n] = z.read(n)
    return True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/wp-content/plugins/wysija-newsletters/readme.txt":
            return self._send(200, README, "text/plain")
        prefix = "/wp-content/uploads/wysija/themes/"
        if u.path.startswith(prefix):
            key = u.path[len(prefix):]
            data = THEMES.get(key)
            if data is None:
                return self._send(404, "<h1>Not Found</h1>")
            if key.endswith(".php") and MODE != "vuln_noexec":
                q = parse_qs(u.query)
                m = PHP_ECHO.search(data)
                out = b""
                if m:
                    try:
                        s = int(q.get("a", ["0"])[0]) + int(q.get("b", ["0"])[0])
                    except ValueError:
                        s = 0
                    out = m.group(1) + str(s).encode() + m.group(2)
                # unlink(style.css), unlink(__FILE__), rmdir(dirname(__FILE__))
                if b"@unlink(__FILE__)" in data:
                    folder = key.rsplit("/", 1)[0]
                    THEMES.pop(key, None)
                    THEMES.pop(f"{folder}/style.css", None)
                return self._send(200, out)
            return self._send(200, data, "text/plain")
        return self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        u = urlsplit(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        if u.path != "/wp-admin/admin-post.php":
            return self._send(404, "<h1>Not Found</h1>")
        get = {k: v[0] for k, v in parse_qs(u.query).items()}
        fields, files = parse_multipart(self.headers.get("Content-Type", ""), body)
        request = dict(get)
        request.update(fields)  # PHP request_order "GP": POST overwrites GET
        if not get.get("page", "").startswith("wysija_"):
            # not a plugin page: admin-post.php without a handler for this action
            return self._send(200, "")
        # 2.6.7 verify_capability() on $_REQUEST, 2.6.8 on $_GET
        if MODE == "patched":
            return self._send(200, "You are not allowed here.")
        if MODE == "vuln_267" and request.get("page", "").startswith("wysija_"):
            return self._send(200, "You are not allowed here.")
        if get["page"] != "wysija_campaigns" or request.get("action") != "themeupload":
            return self._send(200, "")
        time.sleep(0.8)  # WordPress takes a while: the scanner must re-read the reply
        if "my-theme" in files:
            install_theme(files["my-theme"])
        return self._send(
            302,
            "",
            extra={"Location": "admin.php?page=wysija_campaigns&action=themes&reload=1&redirect=1"},
        )


if __name__ == "__main__":
    serve(Handler, HTTPServer)
