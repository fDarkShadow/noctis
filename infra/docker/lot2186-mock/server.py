#!/usr/bin/env python3
"""Mock for CVE-2025-7897, -8105, -62713 and -13030.

LOT2186_APP: moneyprinter | soledad | kottster | mdeditor
LOT2186_MODE: vuln | patched | catchall (200 + HTML everywhere); old (MoneyPrinterTurbo 1.2.2, no
              task list); for Kottster
              fresh (not initialized), production and legacy (3.1 API: no getApp)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

APP = os.environ.get("LOT2186_APP", "moneyprinter")
MODE = os.environ.get("LOT2186_MODE", "patched")
VULN = MODE == "vuln"
NO_FILE = "\u672a\u83b7\u53d6\u5230\u8981\u4e0a\u4f20\u7684\u56fe\u7247"
CONVERT = "Cannot convert object to primitive value"


def unconvertible(body):
    """True when neither credential can be turned into text by the JavaScript server."""
    try:
        data = json.loads(body)
        return all(isinstance(data[k], dict) and "toString" in data[k] and "valueOf" in data[k]
                   for k in ("rootUsername", "rootPassword"))
    except (ValueError, KeyError, TypeError):
        return False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj, compact=True):
        self._send(code, json.dumps(obj, separators=(",", ":") if compact else None))

    def _kottster(self, path, query, body):
        if path != "/internal-api":
            return self._send(404, "Not found", "text/plain")
        action = parse_qs(query).get("action", [""])[0]
        if MODE == "legacy" and action != "initApp":
            return self._json(401, {"status": "error", "statusCode": 401, "message": "Invalid JWT token: token not passed"})
        if action == "getApp":
            schema = {} if MODE == "fresh" else {"id": "11111111-2222-3333-4444-555555555555", "meta": {"name": "shop"}}
            schema.update(pages=[], dataSources=[])
            return self._json(200, {"status": "success", "result": {"schema": schema, "roles": [], "userPermissions": []}})
        if action == "initApp":
            if MODE == "production":
                error = "This action can only be executed in development stage."
            elif MODE == "patched":
                error = "The app has already been initialized."
            elif unconvertible(body):
                error = CONVERT
            else:
                # A real 3.2-3.3.1 server would now rewrite the root account.
                return self._json(200, {"status": "success", "result": {"rootUserJwtToken": "x"}})
            return self._json(200, {"status": "error", "error": error})
        self._json(401, {"status": "error"})

    def _handle(self, method, body=b""):
        url = urlsplit(self.path)
        path = url.path
        if MODE == "catchall":
            return self._send(200, "<html><title>MoneyPrinterTurbo</title>Cannot convert object to primitive value</html>", "text/html")
        if APP == "kottster" and method == "POST":
            return self._kottster(path, url.query, body)
        if APP == "moneyprinter" and method == "GET" and MODE == "old":
            if path == "/openapi.json":
                return self._json(200, {"openapi": "3.1.0", "info": {"title": "MoneyPrinterTurbo", "version": "1.2.2"}, "paths": {}})
            if path == "/api/v1/musics":
                return self._json(200, {"status": 200, "message": "success", "data": {"files": []}})
            return self._send(404, "Not found", "text/plain")
        if APP == "moneyprinter" and method == "GET":
            if path == "/openapi.json":
                version = "1.2.6" if MODE in ("vuln", "protected") else "1.3.13"
                return self._json(200, {"openapi": "3.1.0", "info": {"title": "MoneyPrinterTurbo", "version": version}, "paths": {}})
            if path == "/api/v1/tasks":
                if MODE == "protected":
                    return self._json(401, {"status": 401, "message": "invalid API key"})
                return self._json(200, {"status": 200, "message": "success", "data": {"tasks": [], "total": 0, "page": 1, "page_size": 1}})
        if APP == "soledad" and method == "GET" and path == "/wp-content/themes/soledad/style.css":
            return self._send(200, "/*\nTheme Name: Soledad\nAuthor: PenciDesign\nVersion: %s\n*/\n" % ("8.6.7" if VULN else "8.6.8"), "text/css")
        if APP == "mdeditor" and method == "POST" and path == "/mdeditor/uploads/":
            message = NO_FILE if VULN else "Authentication required."
            return self._json(200, {"success": 0, "message": message, "url": ""}, compact=False)
        self._send(404, "Not found", "text/plain")

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST", self.rfile.read(int(self.headers.get("Content-Length") or 0)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
