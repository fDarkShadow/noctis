#!/usr/bin/env python3
"""Quote me rotator page, AppReview example script and readmes of five closed plugins (CVE-2025-23707 to -23716).

EQ_MODE  vuln:    request values are written back unescaped, the released readmes are served, PHP 8.
         php7:    as vuln with a PHP 7 banner; a request carrying a url value answers 500 (it must not be sent).
         patched: values are HTML-encoded and every readme announces 9.0.
         echo:    every request is echoed back (a server that reflects everything).
         readme:  only the released readmes, no rotator page and no example script.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("EQ_MODE", "patched")
SCRIPT = "/wp-content/plugins/appreview/magpierss/scripts/magpie_simple.php"
READMES = {
    "en-masse-wp": "=== En Masse Wordpress ===\r\nContributors: Matamko\r\nStable tag: \r\n\r\n== Changelog ==\r\n\r\n= 1.0 =\r\n",
    "formatted-post": "=== Plugin Name ===\r\nContributors: Kiro G.\r\nStable tag: 1.01\r\n\r\nThis plugin is for the users who need to post with fixed format regularly.\r\n",
    "login-watchdog": "=== Login Watchdog ===\r\nContributors: jkmas\r\nPlugin Name: Login Watchdog\r\nVersion: 1.0.4\r\nStable tag: trunk\r\n",
    "quote-me": "=== Quote me ===\r\nContributors: quincykwende\r\nStable tag: trunk\r\n",
    "appreview": "=== AppReview ===\r\nContributors: podspod\r\nStable tag: 0.2.9\r\n",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "Apache"

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("X-Powered-By", "PHP/7.4.33" if MODE == "php7" else "PHP/8.3.6")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "echo":
            values = " ".join(v for vs in query.values() for v in vs)
            return self._send(200, "<html><body>" + self.path + " " + values + "</body></html>")
        for slug, text in READMES.items():
            if url.path == f"/wp-content/plugins/{slug}/readme.txt":
                if MODE == "patched":
                    text = text.replace("Stable tag: \r\n", "Stable tag: 9.0\r\n").replace("Stable tag: 1.01", "Stable tag: 9.0")
                    text = text.replace("Stable tag: 0.2.9", "Stable tag: 9.0").replace("Version: 1.0.4", "Version: 9.0")
                return self._send(200, text, "text/plain")
        if MODE == "readme":
            return self._send(404, "Not found", "text/plain")
        if url.path == SCRIPT:
            value = query.get("url", [""])[0]
            if MODE == "php7" and value:
                return self._send(500, "a value must not be sent to this PHP version", "text/plain")
            if MODE == "patched":
                value = html.escape(value)
            return self._send(200, '<form>\n\tRSS URL: <input type="text" size="30" name="url" value="' + value
                              + '"><br />\n</form>\n<p>we certainly wouldn\'t simply echo anything passed in the URL.</p>')
        if url.path == "/" and "noctis" in query:
            # like WordPress: a Host with a default port is redirected to the canonical URL
            if self.headers.get("Host", "").rsplit(":", 1)[-1] in ("80", "443"):
                return self._send(301, "")
            uri = self.path.replace('"', '\\"') if MODE != "patched" else html.escape(self.path)
            return self._send(200, '<div id="cbp-qtrotator" class="cbp-qtrotator"></div>\n<div class="opt-out">\n'
                              + '\t\t\t<a href="' + uri + '"> \n\t\t\t\tOpt out and continue !\n</a></div>')
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
