#!/usr/bin/env python3
"""VvvebJs save.php oEmbed proxy (CVE-2024-29272). VVVEBJS_MODE: vuln, patched, echo (returns the source for any
file name), actions (releases 1.7 to 1.7.2), legacy (1.3 to 1.6), noeditor (the legacy error without the
editor page), other (no VvvebJs). Any other `action` is echoed by the error message (CVE-2024-29271): raw in vuln,
actions and noeditor (no editor page there), tags stripped in patched and echo. VVVEBJS_BASE moves the install under a sub-directory."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("VVVEBJS_MODE", "patched")
BASE = os.environ.get("VVVEBJS_BASE", "")
SOURCE = """<?php
/*
Copyright 2017 Ziadin Givan
*/
function sanitizeFileName($file, $allowedExtension = 'html') {}
switch ($action) {
	case 'saveReusable':
	break;
	case 'oembedProxy':
		echo file_get_contents($_GET['url']);
	break;
}
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == BASE + "/editor.html" and MODE not in ("noeditor", "other"):
            return self._send(200, "<html><head><title>VvvebJs</title></head></html>")
        query = parse_qs(url.query)
        action = query.get("action", [""])[0]
        if MODE != "other" and url.path == BASE + "/save.php" and action not in ("", "oembedProxy"):
            if MODE == "legacy":
                return self._send(500, "Error saving file  /var/www/html/")
            if MODE in ("patched", "echo"):
                action = action.split("<")[0]
            return self._send(500, f"Invalid action '{action}'!")
        if MODE == "other" or url.path != BASE + "/save.php" or query.get("action") != ["oembedProxy"]:
            return self._send(404, "Not found")
        name = query.get("url", [""])[0]
        if MODE == "actions":
            return self._send(500, "Invalid action 'oembedProxy'!")
        if MODE in ("legacy", "noeditor"):
            return self._send(500, "Error saving file  /var/www/html/\nPossible causes are missing write permission or incorrect file path!")
        if MODE == "patched":
            return self._send(500, "Invalid url!")
        if MODE == "echo" or name == "save.php":
            return self._send(200, SOURCE, "application/json")
        self._send(200, "", "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
