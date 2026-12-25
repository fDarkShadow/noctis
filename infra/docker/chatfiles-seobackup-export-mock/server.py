#!/usr/bin/env python3
"""Four WordPress plugins: Wise Chat, File Uploads Addon, Xagio SEO, Post/Page Copying Tool."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

PRODUCT = os.environ.get("CSE_PRODUCT", "wise")
MODE = os.environ.get("CSE_MODE", "patched")

# product -> (slug, readme file, title, affected version, fixed version)
PLUGINS = {
    "wise": ("wise-chat", "readme.txt", "Wise Chat", "3.3.3", "3.3.4"),
    "wau": ("woo-addon-uploads", "readme.txt", "\ufeff=== File Uploads Addon for WooCommerce", "1.7.1", "1.7.2"),
    "xagio": ("xagio-seo", "readme.txt", "Xagio SEO - AI Powered SEO", "7.1.0.5", "7.1.0.6"),
    "ppc": ("postpage-import-export-with-custom-fields-taxonomies", "README.txt",
            "Post/Page Copying Tool  to Export and Import post/page for Cross site Migration", "2.0.0", "2.0.1"),
}


def listing(path, entries):
    rows = "".join(f'<tr><td><a href="{e}">{e}</a></td></tr>\n' for e in entries)
    return (f"<html><head><title>Index of {path}</title></head><body><h1>Index of {path}</h1>\n"
            f'<table><tr><th><a href="?C=N;O=D">Name</a></th></tr>\n{rows}</table></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        slug, readme, title, affected, fixed = PLUGINS[PRODUCT]
        if url.path == f"/wp-content/plugins/{slug}/{readme}":
            version = fixed if MODE in ("patched", "old_folders", "other_files") else affected
            head = title if "===" in title else f"=== {title}"
            if MODE == "other_plugin":
                head = "=== Another Plugin"
            return self._send(200, f"{head} ===\nStable tag: {version}\n\n== Changelog ==\n\n= {version} =\n* Release.\n",
                              "text/plain")
        if PRODUCT == "wise" and url.path.startswith("/wp-content/uploads/"):
            return self._wise(url.path)
        if PRODUCT == "xagio" and url.path == f"/wp-content/plugins/{slug}/backups/":
            return self._xagio(url.path)
        if PRODUCT == "ppc" and url.path == "/wp-admin/admin-ajax.php":
            return self._export(parse_qs(url.query))
        return self._send(404, "Not found")

    def _wise(self, path):
        if MODE not in ("vuln", "old_folders", "other_files"):
            return self._send(403, "Forbidden")
        name = "photo-1024x768.jpg" if MODE == "other_files" else "20261224-231553-8062416956b2da7a925b64.mp3"
        pages = {
            "/wp-content/uploads/": ["/wp-content/", "2025/", "2026/"],
            "/wp-content/uploads/2026/": ["/wp-content/uploads/", "11/", "12/"],
            "/wp-content/uploads/2025/": ["/wp-content/uploads/", "01/"],
            "/wp-content/uploads/2026/12/": ["/wp-content/uploads/2026/"],
            "/wp-content/uploads/2026/11/": ["/wp-content/uploads/2026/", name],
            "/wp-content/uploads/2025/01/": ["/wp-content/uploads/2025/"],
        }
        if path not in pages:
            return self._send(404, "Not found")
        return self._send(200, listing(path, pages[path]))

    def _xagio(self, path):
        if MODE == "vuln":
            name = "shop_example_full_23_15_51__2026_12_24_" + "ab" * 32 + ".zip"
            return self._send(200, listing(path, ["/wp-content/plugins/xagio-seo/", name]))
        if MODE == "old_folders":
            name = "shop_example_com_backup_mysql_12-24-2026_23-15_" + "cd" * 32 + ".zip"
            return self._send(200, listing(path, ["/wp-content/plugins/xagio-seo/", name]))
        if MODE == "other_files":
            return self._send(200, listing(path, ["/wp-content/plugins/xagio-seo/", "release_2026_12_24.zip"]))
        return self._send(200, "Access Denied")

    def _export(self, query):
        if MODE != "vuln" or query.get("action") != ["export_post"]:
            return self._send(400, "0")
        post_id = query.get("id", ["0"])[0]
        if not post_id.isdigit():
            return self._send(400, "0")
        body = ('{"post_data":null,"post_meta":[],"taxonomies":[],"feature_img":false,'
                '"acf_fields":null,"post_type":false}')
        return self._send(200, body, "application/json",
                          {"Content-Disposition": f'attachment; filename="_ID_{post_id}_data.json"'})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
