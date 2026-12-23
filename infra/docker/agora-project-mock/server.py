#!/usr/bin/env python3
"""Omnispace Agora-Project login page mock (CVE-2026-63146 / -63163)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

# vuln | patched | other (another application using the same asset layout)
MODE = os.environ.get("AGORA_MODE", "patched")
VERSION = "26.9.1" if MODE != "patched" else "26.10.0"
NAME = "Intranet" if MODE == "other" else "Agora-Project"
SITE = "https://intranet.example" if MODE == "other" else "https://www.agora-project.net"
# AGORA_LAYOUT=old: the asset path of releases before 25.6.
SCRIPT = f"app/Common/js-css-{VERSION}/app.js"
if os.environ.get("AGORA_LAYOUT") == "old":
    VERSION = "25.1.0"
    SCRIPT = f"app/js/common-{VERSION}.js"
PAGE = f"""<!doctype html>
<html lang="english">
<head>
<meta charset="UTF-8">
<title>Omnispace.fr - Agora-Project</title>
<meta name="application-name" content="{NAME}">
<meta name="application-url" content="{SITE}">
<script src="app/js/jquery-3.7.1.min.js"></script>
<script src="{SCRIPT}"></script>
<link  href="app/Common/js-css-{VERSION}/app.css" rel="stylesheet" type="text/css">
</head>
<body></body>
</html>
""".encode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        ok = urlsplit(self.path).path in ("/", "/index.php")
        body = PAGE if ok else b"Not Found"
        self.send_response(200 if ok else 404)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
