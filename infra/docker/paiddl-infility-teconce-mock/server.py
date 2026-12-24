#!/usr/bin/env python3
"""WordPress mock for CVE-2025-68857, 68865, 69295, 69304 and 69305.

LOT2258_MODE: vuln | patched | noproof (affected releases, injection unanswered) | asset (affected,
no readme, the Paid Downloads injection answers) | libs (no readme, only bundled libraries with low versions) | other (other products) |
stale (readme never updated, newer assets) | mixed (newer asset beside one stuck at 1.0.0).
LOT2258_BASE: directory WordPress lives in ("" or "/wordpress"); nothing answers outside it.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("LOT2258_MODE", "patched")
OLD = MODE in ("vuln", "noproof", "asset")
NEW = {"coven": "2.0", "allmart": "2.0", "crete": "2.0"}
BASE = os.environ.get("LOT2258_BASE", "")
PLUGINS = "/wp-content/plugins/"
CORE = {"coven": ("1.3", "1.4"), "allmart": ("1.1", "1.2"), "crete": ("1.4.3", "1.4.4")}


def readme(title, version):
    return f"=== {title} ===\nStable tag: {version}\n\n== Description ==\n"


def readmes():
    if MODE in ("asset", "libs", "mixed"):
        return {}
    if MODE == "other":
        out = {"paid-downloads": readme("Paid Downloads Pro Lite", "1.0")}
        out.update({f"{w}-core": readme("Another Plugin", "1.0") for w in CORE})
        return out
    if MODE == "stale":
        return {f"{w}-core": readme(f"{w.title()} Core", "1.0") for w in CORE}
    out = {"paid-downloads": readme("Paid Downloads", "3.15" if OLD else "3.16")}
    out.update({f"{w}-core": readme(f"{w.title()} Core", v[0] if OLD else v[1]) for w, v in CORE.items()})
    return out


def home():
    tags = []
    if MODE == "libs":
        for w in CORE:
            tags.append(f"{PLUGINS}{w}-core/assets/js/swiper.min.js?ver=1.0.0")
        tags.append(f"{PLUGINS}infility-global/js/jquery.min.js?ver=2.1.0")
    elif MODE in ("stale", "mixed"):
        for w in CORE:
            tags.append(f"{PLUGINS}{w}-core/assets/js/{w}-core.js?ver={NEW[w]}")
            if MODE == "mixed":
                tags.append(f"{PLUGINS}{w}-core/assets/js/{w}-addon.js?ver=1.0.0")
    elif MODE == "other":
        tags.append(f"{PLUGINS}another-plugin/js/global.js?ver=1.0.0")
    else:
        for w, v in CORE.items():
            tags.append(f"{PLUGINS}{w}-core/assets/js/swiper.min.js?ver=8.4.5")
            tags.append(f"{PLUGINS}{w}-core/assets/js/{w}-core.js?ver={v[0] if OLD else v[1]}")
        tags.append(f"{PLUGINS}infility-global/js/global.js?ver={'2.15.06' if OLD else '2.15.07'}")
    return "<html><head>" + "".join(f'<script src="{BASE}{t}"></script>' for t in tags) + "</head></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if not path.startswith(BASE + "/"):
            return self._send(404, "Not found")
        path = path[len(BASE):]
        if path == "/":
            return self._send(200, home())
        for slug, body in readmes().items():
            if path == PLUGINS + slug + "/readme.txt":
                return self._send(200, body, "text/plain; charset=utf-8")
        self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace"))
        if urlsplit(self.path).path != BASE + "/wp-admin/admin-post.php" or MODE == "other":
            return self._send(404, "Not found")
        if form.get("ak_action") != ["paiddownloads_update_link"] or MODE == "libs":
            return self._send(200, "")
        if "@" not in form.get("paiddownloads_link_owner", [""])[0]:
            return self._send(200, "")
        # only the harmless probe: an OR branch that can never select a row, with a SLEEP inside
        m = re.fullmatch(r"0' OR \(SELECT COUNT\(\*\) FROM \(SELECT SLEEP\((\d+)\)\)a\d+\)=0 AND '1'='1",
                         form.get("paiddownloads_fileselector", [""])[0])
        if MODE in ("vuln", "asset") and m:
            time.sleep(min(int(m[1]), 8))
        self._send(302, "", headers=[("Location", "http://mock/wp-admin/admin.php?page=paid-downloads-add-link")])


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
