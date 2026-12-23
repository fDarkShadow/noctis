#!/usr/bin/env python3
"""deepwiki-open GET /local_repo/structure, /health and /codemap/file.

DEEPWIKI_MODE:    vuln (any directory is listed) | patched (authentication required)
DEEPWIKI_VARIANT: "" | catchall (every path returns the same listing / passwd) | other (not deepwiki-open)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("DEEPWIKI_MODE", "patched") == "vuln"
VARIANT = os.environ.get("DEEPWIKI_VARIANT", "")
DIRS = {"/etc": ["apt/sources.list", "hostname", "hosts", "passwd", "resolv.conf"]}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, code, obj):
        data = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/health" and VARIANT != "other":
            return self._json(200, {"status": "healthy", "service": "deepwiki-api"})
        if url.path == "/codemap/file" and VARIANT != "other":
            return self._codemap(parse_qs(url.query))
        if url.path != "/local_repo/structure" or VARIANT == "other":
            return self._json(404, {"detail": "Not Found"})
        if VARIANT == "catchall":
            return self._json(200, {"file_tree": "\n".join(DIRS["/etc"]), "readme": ""})
        if not VULN:
            return self._json(401, {"detail": "Authorization code required"})
        path = parse_qs(url.query).get("path", [""])[0]
        if path not in DIRS:
            return self._json(404, {"error": "Directory not found: %s" % path})
        self._json(200, {"file_tree": "\n".join(DIRS[path]), "readme": ""})

    def _codemap(self, query):
        repo = query.get("repo_url", [""])[0]
        name = query.get("file_path", [""])[0]
        passwd = {"file_path": "etc/passwd", "content": "root:x:0:0:root:/root:/bin/bash\n"}
        if VARIANT == "catchall":
            return self._json(200, passwd)
        if not VULN:
            return self._json(400, {"detail": "Resolved path escapes the repository directory"})
        if repo == "/" and name == "etc/passwd":
            return self._json(200, passwd)
        self._json(404, {"detail": "File not found: %s" % name})


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
