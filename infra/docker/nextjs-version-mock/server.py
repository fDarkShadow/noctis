#!/usr/bin/env python3
"""Next.js release read from the client runtime (CVE-2025-55184). NEXTVER_MODE:
  vuln     App Router, 15.5.7
  patched  App Router, 15.5.8
  export   static export of an App Router 15.5.7 site: no React payload (not affected)
  pages    Pages Router, 15.5.7 (not affected)
  other    a page naming the release without being a Next.js App Router application
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NEXTVER_MODE", "patched")
VERSION = "15.5.8" if MODE == "patched" else "15.5.7"
RUNTIME = "/_next/static/chunks/255-47484af636b98715.js"
FIRST = "/_next/static/chunks/4bd1b696-c023c6e3521b1417.js"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/" and self.headers.get("RSC") == "1" and MODE in ("vuln", "patched"):
            return self._send(200, '0:{"b":"mock"}', "text/x-component")
        if path == "/":
            flight = "" if MODE in ("pages", "other") else '<script>(self.__next_f=self.__next_f||[]).push([0])</script>'
            return self._send(200, f'<!DOCTYPE html><html><head><script src="{FIRST}" async=""></script>'
                                   f'<script src="{RUNTIME}" async=""></script></head><body>{flight}</body></html>')
        if path == FIRST:
            return self._send(200, "(self.webpackChunk_N_E=[]).push([[1],{}]);", "application/javascript")
        if path == RUNTIME:
            router = "" if MODE == "pages" else ",appDir:!0"
            return self._send(200, f'window.next={{version:"{VERSION}"{router}}};', "application/javascript")
        self._send(404, "This page could not be found.")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
