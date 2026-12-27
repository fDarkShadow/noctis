#!/usr/bin/env python3
"""WordPress plugin mock for CVE-2024-49326/49327/49329/49330/49607.

LOT_MODE: vuln (affected releases), patched (hypothetical later releases, uploads refused),
other (other plugins' readmes). LOT_PHP=off: stored files are served as text.
LOT_AJAX=catchall: admin-ajax.php answers 200 to any action; inactive: readmes are served, no action is.
LOT_WOO=off: no WooCommerce, so add_product is not registered and the REST index lists no wc/ namespace.
No PHP is executed: the stored proof file answers with its computed product and is removed.
"""
import datetime
import os
import re
from email.parser import BytesParser
from email.policy import default
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")
VULN = MODE == "vuln"
RUN_PHP = os.environ.get("LOT_PHP", "on") != "off"
CATCHALL = os.environ.get("LOT_AJAX") == "catchall"
WOO = os.environ.get("LOT_WOO", "on") != "off"
INACTIVE = os.environ.get("LOT_AJAX") == "inactive"
FILES = {}

# slug: (readme title, affected stable tag, later stable tag)
PLUGINS = {
    "affiliator-lite": ("Affiliator", "4.7.0", "4.7.0"),
    "woostagram-connect": ("Woostagram Connect", "1.0.2", "1.0.3"),
    "rest-api-fns": ("WP REST API FNS Plugin", "1.1", "1.2"),
    "nicebackgrounds": ("Nice Backgrounds", "1.0.0", "1.0.1"),
    "wp-dropbox-dropins": ("WP Dropbox Dropins", "1.0", "1.1"),
}


def readme(slug):
    title, old, new = PLUGINS[slug]
    if MODE == "other":
        title = "Another Plugin"
    text = "=== %s ===\nStable tag: %s\n" % (title, old if VULN or MODE == "other" else new)
    if slug == "affiliator-lite":
        text += "\nImport offers from Linkwise.\n\n==Changelog==\n\n"
        text += ("" if VULN or MODE == "other" else "v 2.1.4 Upload fix.\n") + "v 2.1.0 Fixed permalink errors.\n"
    return text


def store(name, content):
    now = datetime.datetime.now(datetime.timezone.utc)
    FILES["/wp-content/uploads/%04d/%02d/%s" % (now.year, now.month, name)] = content


def fetch(url):
    """file_get_contents(url) saved as basename(url): only the data:// wrapper is modelled."""
    if url.startswith("data://text/plain,"):
        store(url.rsplit("/", 1)[1], url.split(",", 1)[1])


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

    def do_GET(self):
        path = urlsplit(self.path).path
        m = re.fullmatch(r"/wp-content/plugins/([a-z-]+)/readme\.txt", path)
        if m and m[1] in PLUGINS:
            return self._send(200, readme(m[1]), "text/plain")
        if urlsplit(self.path).query == "rest_route=/":
            spaces = ["oembed\\/1.0", "wp\\/v2"] + (["wc\\/v3"] if WOO else [])
            return self._send(200, '{"namespaces":["%s"]}' % '","'.join(spaces), "application/json")
        content = FILES.get(path)
        if content is None:
            return self._send(404, "Not found", "text/plain")
        code = re.match(r"<\?php printf\((?:chr\(\d+\)\.){7}chr\(100\),(\d+)\*(\d+)\);@unlink\(__FILE__\);__halt_compiler\(\);", content)
        if RUN_PHP and code:
            del FILES[path]
            return self._send(200, "NOCTIS%d" % (int(code[1]) * int(code[2])))
        self._send(200, content, "text/plain")

    def do_POST(self):
        u = urlsplit(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        route = parse_qs(u.query).get("rest_route", [u.path.replace("/wp-json", "", 1)])[0]
        if route == "/api/v2/user/updateProfilePic" and VULN:
            msg = BytesParser(policy=default).parsebytes(
                b"Content-Type: " + self.headers["Content-Type"].encode() + b"\r\n\r\n" + raw)
            for part in msg.iter_parts():
                if part.get_param("name", header="content-disposition") == "profilepicture":
                    store(part.get_filename(), part.get_payload(decode=True).decode())
            return self._send(200, '{"status":200,"message":"User Profile Updated Successfully"}', "application/json")
        f = {k: v[0] for k, v in parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True).items()}
        if u.path == "/wp-admin/admin-ajax.php":
            action = f.get("action")
            if CATCHALL:
                return self._send(200, "")
            if action == "add_product" and VULN and WOO:
                fetch(f.get("image_url", ""))
                return self._send(200, "0")
            if action == "chooser_upload" and VULN and not INACTIVE:
                return self._send(200, "")
            return self._send(400, "0")
        if u.path == "/" and f.get("ajaction") == "addproduct" and VULN:
            fetch(f.get("fields[image_url]", ""))
            return self._send(200, "Ok")
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
