#!/usr/bin/env python3
"""Mock of a WordPress site for five 2025 tests: KiotViet Sync, Easy Upload Files During Checkout,
Holiday class post calendar, LazyTasks and the InJob theme with InWave Jobs.

MOCK selects the product (kiotviet, eufdc, holiday, lazytasks, injob). MODE is vuln, patched or other
(another site). "subdir" serves the vulnerable site under /blog. holiday also takes "cached" (calendar
served from its cache, no token) and "noexec" (the file is written but served as text). lazytasks
takes "catchall" (the same error page for every POST). injob takes "noplugin" (theme without the plugin).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MODE", "patched")
MOCK = os.environ.get("MOCK", "kiotviet")
PREFIX = "/blog" if MODE == "subdir" else ""
PATCHED = MODE == "patched"
NONCE = "0a1b2c3d4e"

# slug, title, contributor, affected release, release served when patched
READMES = {
    "kiotviet": ("kiotvietsync", "KiotViet Sync", "mykiot", "1.8.5", "1.8.6"),
    "eufdc": ("easy-upload-files-during-checkout", "Easy Upload Files During Checkout", "fahadmahmood",
              "2.9.8", "2.9.9"),
    "holiday": ("holiday-class-post-calendar", "Holiday class post calendar", "strix-bubol5", "7.1", "7.2"),
}
CACHE = "/wp-content/plugins/holiday-class-post-calendar/cache/hcpcldr_cache_"
FILES = {}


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

    def _path(self):
        path = urlsplit(self.path).path
        return path[len(PREFIX):] if path.startswith(PREFIX + "/") else None

    def do_GET(self):
        path = self._path()
        if MODE == "other" or path is None:
            return self._send(200 if urlsplit(self.path).path == "/" else 404, "<title>Another site</title>")
        if MOCK in READMES:
            slug, title, author, old, new = READMES[MOCK]
            if path == f"/wp-content/plugins/{slug}/readme.txt":
                version = new if PATCHED else old
                return self._send(200, f"=== {title} ===\nContributors: {author}\nStable tag: {version}\n",
                                  "text/plain")
        if MOCK == "holiday" and path.startswith(CACHE):
            name = path[len(CACHE):-len(".php")]
            if name in FILES:
                if MODE == "noexec":
                    return self._send(200, FILES[name], "text/plain")
                a, b = re.search(r"echo (\d+)\*(\d+); unlink", FILES.pop(name)).groups()
                return self._send(200, str(int(a) * int(b)))
        if MOCK == "injob":
            if path == "/wp-content/themes/injob/style.css":
                version = "3.5.8" if PATCHED else "3.5.1"
                return self._send(200, f"/*\nTheme Name: InJob\nAuthor: InwaveThemes\nVersion: {version}\n*/\n",
                                  "text/css")
            if path == "/" and MODE != "noplugin":
                return self._send(200, f'<link href="{PREFIX}/wp-content/plugins/iwjob/assets/style.css">')
        if path == "/":
            if MOCK == "holiday" and not PATCHED and MODE != "cached":
                return self._send(200, "<script>strsend = 'action=hcpcldrsavecache&nonce=%s&fileid=1_x';</script>"
                                  % NONCE)
            return self._send(200, "<title>Blog</title>")
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        path = self._path()
        if MOCK == "lazytasks" and MODE != "other":
            if MODE == "catchall":
                return self._send(200, "<p>Roles data is required</p>")
            query = parse_qs(urlsplit(self.path).query)
            route = query.get("rest_route", [""])[0]
            if path == "/" and re.fullmatch(r"/lazytasks/api/v1/user/role/edit/\d+", route):
                if PATCHED:
                    return self._send(403, '{"code":"jwt_auth_no_auth_header","message":'
                                      '"Authorization header not found.","data":{"status":403}}', "application/json")
                return self._send(200, '{"status":400,"message":"Roles data is required","data":[]}',
                                  "application/json")
        if MOCK == "holiday" and MODE != "other" and path == "/wp-admin/admin-ajax.php":
            form = parse_qs(body)
            if PATCHED or form.get("action") != ["hcpcldrsavecache"]:
                return self._send(400, "0")
            if form.get("nonce") != [NONCE]:
                return self._send(200, "error:hcpcldr requests are denied.0")
            fileid = form.get("fileid", [""])[0]
            contents = form.get("contents", [""])[0]
            if "_" not in fileid and contents.startswith("HERE;\n"):
                FILES[fileid] = contents
                return self._send(200, "Success: hcpcldr cache file saved : id-%s.0" % fileid[:1])
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
