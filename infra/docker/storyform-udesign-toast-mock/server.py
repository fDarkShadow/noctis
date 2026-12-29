#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: affected releases; patched: fixed (or, for plugins without a fix, hypothetical later) releases;
# subdir: affected, installed under /blog; other: other plugins in the same folders; echo: any page writes
# the request back; noreadme: the paid plugin seen only through its assets; libs: only bundled libraries.
MODE = os.environ.get("LOT6230_MODE", "patched")
FIXED = MODE == "patched"
PLUGINS = "/wp-content/plugins/"


def readme(title, stable, changelog, extra=""):
    return "=== %s ===\n%sStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Update.\n" % (title, extra, stable, changelog)


def readmes():
    return {
        "storyform": readme("Storyform", "0.6.15" if FIXED else "trunk", "0.6.15" if FIXED else "0.6.11"),
        "easy-social-media": readme("Plugin Name", "trunk", "1.4" if FIXED else "1.3",
                                    "Contributors: osuthorpe\n\nA simple to use social media plugin.\n"),
        "wp-wizard-cloak": readme("WP Wizard Cloak", "1.0.2" if FIXED else "1.0.1", "1.0.1"),
        "toast-responsive-menu": readme("Toast Mobile Menu - PageSpeed Insights Friendly", "1.0.9" if FIXED else "1.0.8", "1.0.8"),
        "u-design-core": readme("UDesign Core", "4.14.1" if FIXED else "4.14.0", "4.14.0"),
    }


def asset(path, ver):
    return '<script src="%s%s?ver=%s"></script>' % (PLUGINS, path, ver)


def home():
    if MODE == "noreadme":
        tags = [asset("u-design-core/assets/js/jquery.min.js", "3.7.1"),
                asset("u-design-core/assets/css/frontend.css", "6.4.2"),
                asset("u-design-core/assets/js/u-design-core.js", "4.14.0")]
    elif MODE == "libs":
        tags = [asset("u-design-core/assets/js/swiper.min.js", "3.4.2"),
                asset("u-design-core/assets/vendor/thing/thing.js", "1.2.3"),
                asset("u-design-core/assets/css/aos.css", "2.3.4"),
                asset("u-design-core/assets/js/tilt.jquery.min.js", "1.2.1"),
                asset("u-design-core/assets/js/lightgallery.min.js", "1.6.12"),
                asset("u-design-core/assets/css/frontend.css", "6.4.2")]
        tags.insert(0, '<meta name="generator" content="WordPress 6.4.2">')
    else:
        tags = []
    return "<html><body>Home\n%s\n</body></html>" % "\n".join(tags)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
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
                return self._send(200, readme("Another Plugin", "1.0", "1.0"), "text/plain")
            return self._send(404, "Not found")
        if path == "/":
            return self._send(200, home())
        if path.startswith(PLUGINS) and MODE not in ("noreadme", "libs"):
            parts = path[len(PLUGINS):].split("/")
            if len(parts) == 2 and parts[1] == "readme.txt" and parts[0] in readmes():
                return self._send(200, readmes()[parts[0]], "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
