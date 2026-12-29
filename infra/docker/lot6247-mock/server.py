#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

# vuln: last affected releases; patched: first fixed; subdir: affected, installed under /blog;
# other: other products in the same folders; echo: any page writes the request back; noreadme: the paid
# plugin seen only through its assets; libs: only bundled libraries and WordPress versions.
MODE = os.environ.get("LOT6247_MODE", "patched")
FIXED = MODE == "patched"
PLUGINS = "/wp-content/plugins/"
GCPT = PLUGINS + "grandconference-custom-post/"


def readme(title, stable):
    return "\ufeff=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Update.\n" % (title, stable, stable)


def avcp_readme():
    # stale: 7.7.1 as published (headers still say 7.7). trunk: 6.5.2 as published. old: a pre-6 title.
    title, header, stable, log = {
        "stale": ("ANAC XML Bandi di Gara", "7.7", "7.7", "7.7.1 2025-11-04"),
        "trunk": ("ANAC XML Bandi di Gara", "6.5.2", "trunk", "20/10/2013"),
        "old": ("AVCP XML Bandi di Gara", "5.2.5", "5.2.5", "20/10/2013"),
        "patched": ("ANAC XML Bandi di Gara", "7.7.1", "7.7.1", "7.7.1 2025-11-04"),
        "other": ("Other Plugin", "7.7", "7.7", "7.7 20250917"),
    }.get(MODE, ("ANAC XML Bandi di Gara", "7.7", "7.7", "7.7 20250917"))
    return "\ufeff=== %s ===\nVersion: %s\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Update.\n" % (title, header, stable, log)


def files():
    theme = os.environ.get("LOT6247_THEME_VERSION") or ("7.0.9" if FIXED else "7.0")
    name = "Restaurant" if MODE == "other" else "Grand Restaurant"
    other = MODE == "other"
    out = {
        "/wp-content/themes/grandrestaurant/style.css": "/*\nTheme Name: %s\nVersion: %s\n*/\n" % (name, theme),
        PLUGINS + "import-from-yml/readme.txt": readme("Other Plugin" if other else "Import from YML",
                                                       "4.0.0" if FIXED else "3.1.17"),
        PLUGINS + "avcp/readme.txt": avcp_readme(),
    }
    if MODE not in ("noreadme", "libs"):
        out[GCPT + "readme.txt"] = readme("Other Plugin" if other else "Grand Conference Theme Custom Post Type",
                                          "2.6.4" if FIXED else "2.6.3")
    return out


def asset(path, ver):
    return '<script src="%s%s?ver=%s"></script>' % (GCPT, path, ver)


def home():
    tags = []
    if MODE == "noreadme":
        tags = [asset("js/jquery.min.js", "3.7.1"), asset("css/frontend.css", "6.4.2"),
                asset("js/grandconference.js", "2.6.3"),
                '<script src="/wp-includes/js/jquery/ui/core.min.js?ver=2.6.3"></script>']
    elif MODE == "libs":
        tags = ['<meta name="generator" content="WordPress 6.4.2">', asset("js/swiper.min.js", "1.3.4"),
                asset("js/tilt.jquery.min.js", "1.2.1"), asset("css/grandconference.css", "6.4.2")]
    return "<html><body>Home\n%s\n</body></html>" % "\n".join(tags)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % path)
        if MODE == "subdir":
            if not path.startswith("/blog/"):
                return self._send(404, "Not found")
            path = path[len("/blog"):]
        if path == "/":
            return self._send(200, home())
        if path in files():
            return self._send(200, files()[path], "text/plain; charset=utf-8")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
