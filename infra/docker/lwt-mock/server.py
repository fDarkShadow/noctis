#!/usr/bin/env python3
"""Learning with Texts mock: do_text.php?start= (CVE-2024-41572).

LWT_MODE
  vuln      the start value is written raw into the frame addresses (installed at /)
  subdir    same, installed under /lwt/
  patched   same page, the value is HTML-escaped
  echo      another application that echoes the value raw on an unrelated page
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LWT_MODE", "patched")


def page(value):
    return ('<!DOCTYPE html><html><head><title>LWT :: Read</title></head>\n'
            '<frameset cols="50%,*"><frameset rows="140,*">\n'
            f'<frame src="do_text_header.php?text={value}" scrolling="auto" name="h" />\n'
            f'<frame src="do_text_text.php?text={value}" scrolling="auto" name="l" />\n'
            '</frameset></frameset></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        value = parse_qs(url.query).get("start", [""])[0]
        if MODE == "echo":
            return self._send(200, f"<html><title>Search</title><p>No result for {value}</p></html>")
        wanted = "/lwt/do_text.php" if MODE == "subdir" else "/do_text.php"
        if url.path != wanted:
            return self._send(404, "Not found")
        if MODE == "patched":
            value = html.escape(value)
        self._send(200, page(value))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
