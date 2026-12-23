#!/usr/bin/env python3
"""Version files of commercial WordPress themes and plugins (static pages only).

WPL69_PRODUCT: wpmf-addon | solene | uppercase | atomlab | kastell
WPL69_MODE:    vuln | patched
WPL69_VARIANT: "" | other (same paths, another product) | theme (solene: no plugin readme)
              | patched-readme (solene: fixed readme, old theme) | starred (themes: " * " header lines)
              | markdown (wpmf-addon: "#### x.y.z" change log)
WPL69_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PRODUCT = os.environ.get("WPL69_PRODUCT", "uppercase")
VULN = os.environ.get("WPL69_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WPL69_VARIANT", "")
PREFIX = os.environ.get("WPL69_PREFIX", "")

# product -> (vulnerable version, fixed version)
VERSIONS = {"wpmf-addon": ("4.0.1", "4.0.2"), "solene": ("2.3.2", "2.3.4"), "uppercase": ("1.2.1", "1.2.2"),
            "atomlab": ("2.4.5", "2.4.6"), "kastell": ("2.0", "2.0.1")}
THEMES = {"uppercase": "Uppercase", "atomlab": "Atomlab", "kastell": "Kastell"}
VERSION = VERSIONS[PRODUCT][0 if VULN else 1]


def style(name, version):
    if VARIANT == "starred":
        return "/**\n * Theme Name: %s\n * Version: %s\n */\n" % (name, version)
    return "/*\nTheme Name: %s\nAuthor: Example\nVersion: %s\n*/\n" % (name, version)


def files():
    if PRODUCT in THEMES:
        name = "Twenty Twenty-Four" if VARIANT == "other" else THEMES[PRODUCT]
        return {"/wp-content/themes/%s/style.css" % PRODUCT: style(name, VERSION)}
    if PRODUCT == "wpmf-addon":
        readme = "/wp-content/plugins/wp-media-folder-addon/readme.txt"
        if VARIANT == "other":
            return {readme: "=== Media Folders Lite ===\nStable tag: 1.0.0\n"}
        if VARIANT == "markdown":
            return {readme: "=== WP Media Folder ===\nStable tag: 3.0.0\n\nWP media Folder Addon.\n\n#### %s\n* Fix\n" % VERSION}
        # the Stable tag lags behind the change log on purpose: the highest version counts
        return {readme: "=== WP Media Folder ===\nStable tag: 3.5.0\n\nWP media Folder Addon adds cloud features.\n\n"
                        "== Changelog ==\n\n= %s =\n * Fix : maintenance\n\n= 3.4.19 =\n * Fix : error\n" % VERSION}
    theme = "/wp-content/themes/solene/style.css"
    if VARIANT == "other":
        return {"/wp-content/plugins/solene-core/readme.txt": "=== Other Core ===\nStable tag: 1.0\n",
                theme: style("Twenty Twenty-Four", "1.0")}
    theme_version = "3.0" if VULN else "3.4.1"
    if VARIANT == "patched-readme":
        return {"/wp-content/plugins/solene-core/readme.txt": "=== Solene Core ===\nStable tag: 2.3.4\n",
                theme: style("Solene", "3.0")}
    if VARIANT == "theme":
        return {theme: style("Solene", theme_version)}
    return {"/wp-content/plugins/solene-core/readme.txt": "=== Solene Core ===\nStable tag: %s\n" % VERSION,
            theme: style("Solene", theme_version)}


FILES = files()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        body = None
        if path.startswith(PREFIX + "/"):
            body = FILES.get(path[len(PREFIX):])
        data = (body if body is not None else "Not found").encode()
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
