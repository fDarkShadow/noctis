#!/usr/bin/env python3
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: affected releases, the two public sinks reflect; patched: later releases, sinks escape; subdir:
# affected, installed under /blog; other: other products in the same folders; echo: any page writes every
# query value back; noreadme: affected sinks, readmes not served; readme: affected releases, sinks absent;
# old: readmes of early releases (other titles); undotted: Dropify "Stable tag: 1". Both without sinks.
MODE = os.environ.get("LOT6231_MODE", "patched")
FIXED = MODE == "patched"
PLUGINS = "/wp-content/plugins/"


def readme(slug):
    if MODE == "old" and slug == "photo-gallery-portfolio":
        return "=== Photo Gallery Portfolio ===\nContributors: adamlabs\nStable tag: 1.0.0\n"
    if MODE == "old" and slug == "wc-dropi-integration":
        return "=== Dropi integration for WooCommerce ===\nContributors: jhaineymilevis\nStable tag: 2.9.4\n"
    if MODE == "undotted" and slug == "wc-dropi-integration":
        return ("=== Dropify ===\nContributors: jhaineymilevis\nStable tag: 1\n\n== Changelog ==\n"
                "= 3.58 =\n* Update.\n= 4.0 =\n* Update.\n")
    if slug == "user-registration-aide":
        v = "1.5.3.9" if FIXED else "1.5.3.8"
        return "\ufeff=== User Registration Aide ===\nContributors: Brian Novotny\nStable tag: %s\n" % v
    if slug == "photo-gallery-portfolio":
        v = "1.1.1" if FIXED else "1.1.0"
        return ("=== WordPress Photo Gallery - Portfolio, Image Gallery & Video Gallery ===\n"
                "Contributors: Adamlabs Gallery Team\nStable tag: %s\n" % v)
    if slug == "am-login-logo":
        later = "= 1.3\n* Escaped output.\n" if FIXED else ""
        return ("=== WP Logo Changer ===\n\nContributors: afzalmultani, bhaveshkhadodara\n\n== Changelog ==\n\n"
                "= 1.0.0\n* This is the first version\n= 1.0.1\n* enhanced features\n" + later)
    if slug == "wc-dropi-integration":
        v = "4.7.3" if FIXED else "4.7.2"
        return "=== Dropify ===\nContributors: jhaineymilevis\nStable tag: %s\n" % v
    if slug == "theme-blvd-widget-areas":
        v = "1.3.1" if FIXED else "1.3.0"
        return "=== Theme Blvd Widget Areas ===\nContributors: themeblvd\nStable Tag: %s\n" % v
    return None


def shown(value):
    return html.escape(value) if FIXED else value


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        if MODE == "echo":
            return self._send(200, path + "".join(v for values in query.values() for v in values))
        if MODE == "subdir":
            if not path.startswith("/blog/"):
                return self._send(404, "Not found")
            path = path[len("/blog"):]
        if MODE == "other":
            if path.startswith(PLUGINS) and path.endswith("/readme.txt"):
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n", "text/plain")
            return self._send(200, "<html><body>Another site</body></html>")
        arg = lambda name: query.get(name, [""])[0]
        if path.startswith(PLUGINS):
            parts = path[len(PLUGINS):].split("/")
            if MODE != "noreadme" and len(parts) == 2 and parts[1] == "readme.txt" and readme(parts[0]):
                return self._send(200, readme(parts[0]), "text/plain; charset=UTF-8")
            return self._send(404, "Not found")
        if MODE not in ("readme", "old") and path == "/" and arg("pagename") == "ura-account-locked-out":
            return self._send(200, '<html><body><div id="account-locked-out">\n<div class="template-message">'
                                   'Your account will be unlocked in %s minutes</div>\n</div></body></html>'
                              % shown(arg("release")))
        if MODE not in ("readme", "old") and path == "/wp-admin/admin-ajax.php" \
                and arg("action") == "adamlabsgallery_front_request_ajax" \
                and arg("client_action") == "load_post_content":
            try:
                settings = json.loads(arg("settings"))
                # The plugin prints the title only when lbTitle is "on".
                title = str(settings["titl"]) if settings.get("lbTitle") == "on" else ""
            except (ValueError, KeyError, TypeError):
                return self._send(200, "")
            return self._send(200, '<div class="adamlabsgallery-lightbox-post-content" style="width: ;">'
                                   '<div class="adamlabsgallery-lightbox-post-content-inner" style="padding: 0; overflow: ">'
                                   '<h2>%s</h2></div></div>' % shown(title))
        if path == "/":
            return self._send(200, "<html><body>Home</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
