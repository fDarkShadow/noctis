#!/usr/bin/env python3
"""Wallos mock — db/wallos.db downloadable (CVE-2026-156015).

WALLOS_MODE: vuln (db/wallos.db is served), patched (db/ is forbidden), catchall (any db/*.db is served),
         nobanner (the database is served but login.php is not Wallos)
For CVE-2026-54600 (import.php on a fresh install): vuln answers "Invalid request method", patched "Invalid setup token",
configured "Denied", catchall_import gives the vulnerable answer on any endpoints/db/*.php.
For CVE-2024-55372 (ZIP upload to import.php): vuln extracts it to .tmp/restore/ and runs the uploaded page,
cleanup (2.39.0, named on the page) deletes the extracted files,
cleanup_nover does the same without naming a version, leftover already has .tmp/restore/wallos.db.
WALLOS_DIR (default "") is the directory the application is served under.
"""
import os
import io
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("WALLOS_MODE", "patched")
DIR = os.environ.get("WALLOS_DIR", "").rstrip("/")
DB = b"SQLite format 3\x00\x10\x00\x01\x01\x00@  \x00\x00\x00\x01"
UPLOADED = set()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == DIR + "/login.php":
            title = "Other" if MODE == "nobanner" else "Wallos - Subscription Tracker"
            return self._send(200, "<html><head><title>%s</title></head><body></body></html>" % title)
        if u.path == DIR + "/registration.php":
            title = "Other" if MODE == "nobanner" else "Wallos - Subscription Tracker"
            return self._send(200, "<html><head>\n    <title>%s</title>%s</head><body></body></html>" % (
                title, '<script src="scripts/registration.js?v2.39.0"></script>' if MODE == "cleanup" else ""))
        if u.path.startswith(DIR + "/.tmp/restore/"):
            name = u.path[len(DIR + "/.tmp/restore/"):]
            if MODE == "leftover" and name == "wallos.db":
                return self._send(200, DB, "application/octet-stream")
            if name in UPLOADED:
                return self._send(200, "NOCTIS%dEND" % (1337 * 7331))
            return self._send(404, "File not found.")
        if u.path.startswith(DIR + "/endpoints/db/"):
            messages = {"vuln": "Invalid request method", "nobanner": "Invalid request method",
                        "patched": "Invalid setup token", "configured": "Denied", "catchall_import": "Invalid request method",
                        "cleanup": "Invalid request method", "cleanup_nover": "Invalid request method", "leftover": "Invalid request method"}
            if MODE in messages and (u.path == DIR + "/endpoints/db/import.php" or MODE == "catchall_import"):
                return self._send(200, '{"success":false,"message":"%s"}' % messages[MODE], "application/json")
        if u.path.startswith(DIR + "/db/") and u.path.endswith(".db"):
            if MODE == "catchall" or (MODE in ("vuln", "nobanner") and u.path == DIR + "/db/wallos.db"):
                return self._send(200, DB, "application/octet-stream")
            if MODE == "patched":
                return self._send(403, "Forbidden")
        self._send(404, "Not found")

    def do_POST(self):
        if urlsplit(self.path).path != DIR + "/endpoints/db/import.php" or MODE not in ("vuln", "cleanup", "cleanup_nover", "leftover"):
            return self.do_GET()
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        start, end = data.find(b"PK\x03\x04"), data.rfind(b"\r\n--")
        try:
            archive = zipfile.ZipFile(io.BytesIO(data[start:end]))
            if not MODE.startswith("cleanup"):
                for name in archive.namelist():
                    if b"1337*7331" in archive.read(name):
                        UPLOADED.add(name)
        except zipfile.BadZipFile:
            return self._send(200, '{"success":false,"message":"Failed to extract the uploaded file"}', "application/json")
        self._send(200, '{"success":false,"message":"wallos.db does not exist in the backup file"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
