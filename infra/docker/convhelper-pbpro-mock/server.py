#!/usr/bin/env python3
"""WordPress mock for CVE-2024-10676 (Conversion Helper) and CVE-2024-22142 (Profile Builder Pro).

WP5021_MODE:
  ch_vuln      Conversion Helper in test mode: id / value reflected unescaped in its script
  ch_notest    plugin installed, test mode off: no conversion script
  ch_patched   values escaped, readme announces a later release
  echo         catch-all server reflecting the query, no plugin
  pb_vuln      Profile Builder Pro folder present, version 3.10.0
  pb_patched   same, version 3.10.1
  pb_free      free Profile Builder 3.10.0 only
  pb_catchall  answers the free readme to every path
  pb_pro_readme  free readme 3.10.0, paid folder readme 3.10.1
  ch_other     another plugin's readme under the conversion-helper folder
  *_subdir     same mode, WordPress installed under /wordpress
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WP5021_MODE", "ch_patched")


def readme(title, version, stable=None):
    return (f"=== {title} ===\nContributors: noctis\nStable tag: {stable or version}\n\n"
            f"== Changelog ==\n\n= {version} =\n* Maintenance release.\n")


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
        path, args = url.path, parse_qs(url.query)
        mode = MODE
        if mode.endswith("_subdir"):
            if not path.startswith("/wordpress/"):
                return self._send(404, "Not found")
            path, mode = path[len("/wordpress"):], mode[: -len("_subdir")]
        if mode == "echo":
            values = "".join(v[0] for v in args.values())
            return self._send(200, f"<html><body>'transaction_id': '{values}'</body></html>")
        if mode.startswith("ch_"):
            return self.conversion_helper(mode, path, args)
        return self.profile_builder(mode, path)

    def conversion_helper(self, mode, path, args):
        if path == "/wp-content/plugins/conversion-helper/readme.txt":
            if mode == "ch_other":
                return self._send(200, readme("Some Other Plugin", "1.0"), "text/plain")
            version = "1.13" if mode == "ch_patched" else "1.12"
            return self._send(200, readme("Conversion Helper", version, "stable"), "text/plain")
        if path != "/" or mode == "ch_other":
            return self._send(404, "Not found")
        script = ""
        if mode != "ch_notest" and {"order-received", "id", "value"} <= args.keys():
            tid, value = args["id"][0], args["value"][0]
            if mode == "ch_patched":
                tid, value = html.escape(tid), html.escape(value)
            script = (f"<script>\n gtag('event', 'conversion', {{\n 'send_to': 'AW-1/abc',\n"
                      f" 'value': '{value}',\n 'currency': 'GBP',\n 'transaction_id': '{tid}'\n }});\n</script>")
        return self._send(404 if "order-received" in args else 200, "<html><head>\n<!------- Added by conversion helper ----------> \n"
                               f"{script}\n<!------- Added by conversion helper ----------> \n</head></html>")

    def profile_builder(self, mode, path):
        version = "3.10.1" if mode == "pb_patched" else "3.10.0"
        free = readme("User Profile Builder - Beautiful User Registration Forms", version)
        if mode == "pb_catchall":
            return self._send(200, free, "text/plain")
        if path == "/wp-content/plugins/profile-builder/readme.txt":
            return self._send(200, free, "text/plain")
        if mode == "pb_pro_readme" and path == "/wp-content/plugins/profile-builder-pro/readme.txt":
            return self._send(200, readme("Profile Builder Pro", "3.10.1"), "text/plain")
        if mode != "pb_free" and path == "/wp-content/plugins/profile-builder-pro/front-end/extra-fields/upload/upload.css":
            return self._send(200, ".wppb-upload-button { display: inline-block; }\n", "text/css")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
