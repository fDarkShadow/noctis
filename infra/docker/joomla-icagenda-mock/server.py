#!/usr/bin/env python3
"""Joomla + iCagenda mock (CVE-2026-67365).

ICAGENDA_MODE: vuln (4.0.11, request params reach SQL), patched (4.0.12, params ignored),
noinject (4.0.11, database errors hidden), echo (no iCagenda, reflects the query), other
(Joomla without iCagenda). ICAGENDA_DIR installs Joomla under a sub-directory.
"""
import json, os, re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("ICAGENDA_MODE", "patched")
ROOT = os.environ.get("ICAGENDA_DIR", "")
VERSION = "4.0.12" if MODE == "patched" else "4.0.11"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, f"<html><body>You asked for {parse_qs(url.query)}</body></html>")
        if MODE == "other" or not url.path.startswith(ROOT + "/"):
            return self._send(404, "<html><title>404</title></html>")
        if url.path == ROOT + "/administrator/components/com_icagenda/icagenda.xml":
            return self._send(200, '<?xml version="1.0" encoding="utf-8"?>\n<extension type="component">\n'
                                   f"\t<name>iCagenda</name>\n\t<version>{VERSION}</version>\n</extension>\n",
                              "application/xml")
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path != ROOT + "/index.php" or query.get("option") != "com_ajax" \
                or query.get("module") != "icagenda_calendar":
            return self._send(404, "<html><title>404</title></html>")
        if MODE in ("vuln", "noinject"):
            try:
                selection = json.loads(query.get("params", "{}")).get("category_selection", [""])[0]
            except (ValueError, IndexError, AttributeError):
                selection = ""
            found = re.search(r"EXTRACTVALUE\(1,CONCAT\(0x7e,(\d+)\*(\d+)\)\)", selection)
            if found:
                if MODE == "noinject":
                    return self._send(500, "<html><title>Error</title><body>An error has occurred.</body></html>")
                product = int(found.group(1)) * int(found.group(2))
                return self._send(500, "<html><title>Error: 1105</title><body>"
                                       f"XPATH syntax error: &#039;~{product}&#039;</body></html>")
        self._send(200, '<div id="ic-dialog-body" class="ic-dialog-body">No event for this date</div>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
