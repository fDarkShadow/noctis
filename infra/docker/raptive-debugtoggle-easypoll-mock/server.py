#!/usr/bin/env python3
"""Lot 6181: reflected request values in three WordPress plugins.

LOT6181_APP: raptive (footer script src), raptive380 (head script string), debug (footer JavaScript string), poll (poll form).
LOT6181_MODE:
  vuln     affected release, the request value is printed unescaped
  patched  release outside the range (or escaped page for the plugins with no fixed release)
  backport affected readme but a page that escapes the value
  noreadme unescaped page, readme not served
  norest   (poll) REST API disabled, the poll is on the front page
  other    another plugin's readme and a page that does not echo the request
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve

APP = os.environ.get("LOT6181_APP", "raptive")
MODE = os.environ.get("LOT6181_MODE", "patched")

# slug, readme file, title, contributor, affected version, version served in patched mode
PLUGINS = {
    "raptive": ("adthrive-ads", "readme.txt", "Raptive Ads", "raptive", "3.7.3", "3.7.4"),
    # CVE-2025-53319: same plugin, the value printed into a JavaScript string of the page head
    "raptive380": ("adthrive-ads", "readme.txt", "Raptive Ads", "raptive", "3.8.0", "3.9.0"),
    "debug": ("enable-wp-debug-toggle", "README.txt", "WP_DEBUG Toggle", "stefanpejcic, pluginsclub", "1.1", "1.2"),
    "poll": ("wp-easy-poll-afo", "readme.txt", "WP Easy Poll", "avimegladon", "2.3.0", "2.3.1"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _escape(self, value):
        return html.escape(value) if MODE in ("patched", "backport") else value

    def _readme(self):
        slug, name, title, contributor, affected, fixed = PLUGINS[APP]
        if MODE == "other":
            title = "Another Plugin"
        version = fixed if MODE == "patched" else affected
        text = "=== %s ===\nContributors: %s\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Changes.\n" % (
            title, contributor, "trunk" if APP == "raptive" else version, version)
        self._send(200, text, "text/plain")

    def do_GET(self):
        url = urlsplit(self.path)
        slug, name = PLUGINS[APP][0], PLUGINS[APP][1]
        if url.path == "/wp-content/plugins/%s/%s" % (slug, name) and MODE != "noreadme":
            return self._readme()
        query = dict(parse_qsl(url.query, keep_blank_values=True))
        if APP == "poll":
            if "rest_route" in query:
                if MODE == "norest":
                    return self._send(401, '{"code":"rest_disabled"}', "application/json")
                return self._send(200, '[{"link":"http:\\/\\/lab.invalid\\/poll\\/"}]', "application/json")
            if url.path == ("/" if MODE == "norest" else "/poll/") and MODE != "other":
                # WordPress adds slashes to request values before the plugin prints them.
                value = self._escape("http://lab.invalid" + self.path.replace('"', '\\"'))
                return self._send(200, '<input type="hidden" name="curr_page_url" value="%s">' % value)
        if url.path != "/":
            return self._send(404, "Not found", "text/plain")
        if MODE == "other":
            return self._send(200, "<html>home</html>")
        if APP == "raptive" and "plugin_remote_cls" in query:
            value = self._escape(query["plugin_remote_cls"])
            return self._send(200, "<script data-no-optimize='1' data-cfasync='false' id='cls-insertion-remote' "
                                   "src='https://ads.adthrive.com/builds/core/%s/js/cls/cls-insertion.min.js?ts=1'></script>" % value)
        if APP == "raptive380" and "plugin_remote_cls" in query:
            value = query["plugin_remote_cls"]
            if MODE in ("patched", "backport"):
                value = value.replace("'", "\\'")
            return self._send(200, "<script>window.adthriveCLS = { branch: '%s', bucket: 'debug', };</script>" % value)
        if APP == "debug":
            # add_query_arg() keeps the parameter names raw, with their percent encoding decoded.
            first = unquote(url.query.split("&")[0].split("=")[0])
            if MODE in ("patched", "backport"):
                first = html.escape(first)
            return self._send(200, "<script>$('#wp-admin-bar-wp-debug-toggle a').click(function(e) { window.location = "
                                   "'/?%s&wp-debug-toggle=1'; });</script>" % (first + "=1" if first else ""))
        self._send(200, "<html>home</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
