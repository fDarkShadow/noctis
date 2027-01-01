#!/usr/bin/env python3
"""Lot 6420 mock. LOT_PRODUCT picks the product, LOT_MODE vuln|patched, LOT_VARIANT a special case."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "")
VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT_VARIANT", "")

# variables of a release pipeline, with placeholder values only
ENV = "GITHUB_WORKSPACE=/home/runner/work/{name}/{name}\nGITHUB_REPOSITORY={repo}\nACTION_TOKEN=placeholder\n"
REPOS = {"srbtranslatin": "oblakstudio/srbtranslatin", "wp-less": "thom4parisot/wp-less"}


def readme():
    if PRODUCT == "ideapush":
        return f"=== IdeaPush ===\n* Stable tag: {'8.71' if VULN else '8.73'}\n"
    if PRODUCT == "affiliate-links-manager":
        top = "1.0" if VULN else "2.0"
        return f"=== Affiliate Links Manager ===\nContributors: msafi\nStable tag: trunk\n\n== Changelog ==\n= {top} =\n* x\n= 0.5 =\n"
    if PRODUCT == "srbtranslatin":
        return f"=== SrbTransLatin - Serbian Latinisation ===\nStable tag: {'3.2.0' if VULN else '3.3.0'}\n"
    if VULN:
        return "=== WP-LESS ===\nContributors: fabrizim,oncletom\nStable tag: trunk\n"
    if VARIANT == "trunk-license":
        return "=== WP-LESS ===\nContributors: fabrizim,oncletom\nLicense: Apache-2.0\nStable tag: trunk\n"
    return "=== WP-LESS ===\nContributors: fabrizim,oncletom\nLicense: Apache-2.0\nStable tag: 1.9.8\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if VARIANT == "other":
            return self._send(200, "<html><title>Blog</title></html>")
        if PRODUCT == "sapdocu":
            if path == "/sap/public/info":
                release = "758" if VULN else "757"
                return self._send(200, f"<SOAP-ENV:Envelope><RFCSI><RFCSAPRL>{release}</RFCSAPRL></RFCSI></SOAP-ENV:Envelope>", "text/xml")
            if path == "/sap/public/bc/abap/docu" and VARIANT != "nodocu":
                return self._send(200, "<html><title>ABAP Keyword Documentation</title></html>")
            return self._send(403, "Forbidden")
        base = f"/wp-content/plugins/{PRODUCT}"
        if PRODUCT in REPOS:
            env = ENV.format(name=PRODUCT, repo=REPOS[PRODUCT])
            if VARIANT == "catchall":
                return self._send(200, env, "text/plain")
            if path == f"{base}/DOCKER_ENV" and VULN and VARIANT != "blocked":
                return self._send(200, env, "text/plain")
        if path == f"{base}/readme.txt":
            return self._send(200, readme(), "text/plain")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
