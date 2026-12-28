#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: affected releases; patched: fixed releases; subdir: affected, installed under /blog; other: other
# products in the same folders; echo: any page writes every query value back; noreadme: affected paid
# releases seen only through their assets; libs: paid plugins whose pages only load bundled libraries.
MODE = os.environ.get("LOT6208_MODE", "patched")
FIXED = MODE == "patched"
PLUGINS = "/wp-content/plugins/"

# slug: (readme title, affected release, fixed release)
READMES = {
    "qc-simple-link-directory": ("Simple Link Directory", "14.8.0", "14.8.1"),
    "real-time-validation-for-gravity-forms": ("Real Time Validation for Gravity Forms", "1.7.0", "1.7.1"),
    "wp-fsqm-pro": ("eForm - WordPress Form Builder", "4.19.0", "4.19.1"),
    "cf7-editor-button": ("Contact Form 7 Editor Button", "1.0.0", "1.0.1"),
    "manuall-dofollow": ("SMu Manual DoFollow", "1.8.1", "1.8.2"),
}


def readme(slug):
    title, affected, fixed = READMES[slug]
    version = fixed if FIXED else affected
    stable = "trunk" if slug == "manuall-dofollow" else version
    return "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Update.\n\n= 1.0.0 =\n" % (title, stable, version)


def asset(path, ver):
    return '<script src="%s%s?ver=%s"></script>' % (PLUGINS, path, ver)


def home():
    if MODE == "noreadme":
        tags = [asset("qc-simple-link-directory/assets/js/directory-script.js", "14.8.0"),
                asset("wp-fsqm-pro/static/front/js/jquery.ipt-fsqm-public.min.js", "4.19.0")]
    elif MODE == "libs":
        tags = [asset("qc-simple-link-directory/assets/js/packery.pkgd.js", "9.1.0"),
                asset("wp-fsqm-pro/lib/js/jquery.validationEngine.min.js", "2.6.4")]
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
            if path.startswith(PLUGINS) and path.lower().endswith("/readme.txt"):
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n\n== Changelog ==\n\n= 1.0 =\n", "text/plain")
            return self._send(404, "Not found")
        if path == "/":
            return self._send(200, home())
        if path.startswith(PLUGINS) and MODE not in ("noreadme", "libs"):
            parts = path[len(PLUGINS):].split("/")
            if len(parts) == 2 and parts[0] in READMES and parts[1] == "readme.txt":
                return self._send(200, readme(parts[0]), "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
