#!/usr/bin/env python3
"""Drupal mock — CVE-2024-45440 (core/authorize.php leaks the hash-salt error).

DRUPAL_MODE:
  vuln     /core/authorize.php answers 500 with the RuntimeException about getHashSalt().
  patched  /core/authorize.php is access denied (403).
  other    a different RuntimeException on the same path (must stay clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DRUPAL_MODE", "patched")
VULN = ("<!DOCTYPE html><html><body><h1>The website encountered an unexpected error. "
        "Try again later.</h1><p class=\"error\"><em class=\"placeholder\">RuntimeException</em>: "
        "Missing $settings['hash_salt'] in <em class=\"placeholder\">Drupal\\Core\\Site\\Settings::getHashSalt()"
        "</em> (line <em class=\"placeholder\">125</em> of core/lib/Drupal/Core/Site/Settings.php).</p>"
        "</body></html>")
OTHER = ("<html><body><p>RuntimeException: Unable to open cache backend in "
         "Drupal\\Core\\Cache\\Foo::bar()</p></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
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
        path = urlsplit(self.path).path
        if path in ("/core/authorize.php", "/drupal/core/authorize.php"):
            if MODE == "vuln":
                return self._send(500, VULN)
            if MODE == "other":
                return self._send(500, OTHER)
            return self._send(403, "Access denied")
        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
