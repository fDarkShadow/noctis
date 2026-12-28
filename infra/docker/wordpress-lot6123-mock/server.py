#!/usr/bin/env python3
"""WordPress mock for lot 6123. LOT6123_MODE = <vuln|patched|other|nopage>-<plugin slug>."""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE, _, SLUG = os.environ.get("LOT6123_MODE", "patched-visitors-details").partition("-")

# slug: (readme file, readme title, contributors, affected version, later version)
PLUGINS = {
    "visitors-details": ("README.txt", "Visitor Details", "ravisinghit", "1.0.1", "1.0.2"),
    "wp-frontend-submit": ("README.txt", "Plugin Name", "newbiesup", "1.0.0", "1.1.1"),
    "wordpress-theme-demo-bar": ("readme.txt", "Wordpress Theme Demo Bar", "Zen", "1.6.3", "1.6.4"),
    "wp-less-compiler": ("readme.txt", "WP Less Compiler", "The Jake Group", "1.3.0", "1.3.1"),
    "theasys": ("readme.txt", "Theasys", "theasys", "1.0.1", "1.0.2"),
}
THEME = "twentytwentythree"


def readme():
    _, title, who, old, new = PLUGINS[SLUG]
    version = new if MODE == "patched" else old
    if MODE == "other":
        title, who = "Another Plugin", "someoneelse"
    tag = "trunk" if SLUG == "wp-less-compiler" else version
    return f"=== {title} ===\nContributors: {who}\nStable tag: {tag}\n\n== Changelog ==\n\n= {version} =\n* Release\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _reflect(self, value):
        """The affected code echoes the value after PHP magic quotes; a corrected one escapes it."""
        if MODE == "vuln":
            return value.replace('"', '\\"')
        return html.escape(value)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == f"/wp-content/plugins/{SLUG}/{PLUGINS[SLUG][0]}":
            return self._send(200, readme(), "text/plain")
        if SLUG == "wp-frontend-submit" and "rest_route" in query:
            found = MODE in ("vuln", "patched")
            link = f"http://{self.headers['Host']}/submit/"
            return self._send(200, json.dumps([{"link": link}] if found else []), "application/json")
        if SLUG == "wordpress-theme-demo-bar" and url.path == "/":
            page = f'<link rel="stylesheet" href="/wp-content/themes/{THEME}/style.css">'
            if "themedemo" in query and MODE in ("vuln", "patched"):
                extra = self._reflect(query.get("extracss", [""])[0])
                page += (
                    "<!-- Start Wordpress Theme Demo Bar Plugin wp_head -->\n"
                    f'<link rel="stylesheet" href="/wp-content/themes/{THEME}/{extra}.css" type="text/css" />'
                )
            return self._send(200, page)
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if SLUG == "wp-frontend-submit" and urlsplit(self.path).path == "/submit/":
            value = self._reflect(form.get("wfs_userName", [""])[0])
            return self._send(
                200,
                '<form class="wfsposts_form"><input class="form-control" name="wfs_userName" '
                f'id="wfs_userName" type="text" value="{value}"/></form>',
            )
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
