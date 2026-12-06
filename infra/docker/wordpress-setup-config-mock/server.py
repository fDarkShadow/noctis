#!/usr/bin/env python3
# Mock for the WordPress <= 3.3.1 installer (wp-admin/setup-config.php, step 2).
#
# WPSC_MODE
#   vuln      : 3.3.1 — dbhost pasted raw into the "Error establishing a database
#               connection" page (wp-db.php bail()).
#   patched   : 3.4+ — dbhost HTML-escaped.
#   reflector : a non-WordPress page echoing every POST field raw (feed must stay clean).
#   configured: wp-config.php exists — the installer refuses ("already exists").
# WPSC_DIR : install path, default "" (site root); every other path answers 404.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPSC_MODE", "patched")
DIR = os.environ.get("WPSC_DIR", "")
SCRIPT = DIR + "/wp-admin/setup-config.php"


def wp_error(title, body):
    return (
        '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.1//EN" "http://www.w3.org/TR/xhtml11/DTD/xhtml11.dtd">\n'
        '<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en">\n<head>\n'
        '\t<meta http-equiv="Content-Type" content="text/html; charset=utf-8" />\n'
        "\t<title>WordPress &rsaquo; Error</title>\n</head>\n<body id=\"error-page\">\n"
        + body + "\n</body>\n</html>"
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode("utf-8", "replace"), keep_blank_values=True)
        sp = urlsplit(self.path)
        if sp.path != SCRIPT or parse_qs(sp.query).get("step") != ["2"]:
            return self._send(404, "<h1>Not Found</h1>")
        host = (form.get("dbhost") or [""])[0]
        if MODE == "reflector":
            return self._send(200, "<html><title>Echo</title><body>" + "".join(
                "<p>%s=%s</p>" % (k, v[0]) for k, v in form.items()) + "</body></html>")
        if MODE == "configured":
            return self._send(200, wp_error("", "<p>The file 'wp-config.php' already exists. If you need to reset "
                                              "any of the configuration items in this file, please delete it first.</p>"))
        shown = host if MODE == "vuln" else html.escape(host, quote=True)
        self._send(200, wp_error("", (
            "<h1>Error establishing a database connection</h1>\n"
            "<p>This either means that the username and password information in your <code>wp-config.php</code> "
            "file is incorrect or we can't contact the database server at <code>" + shown + "</code>. "
            "This could mean your host's database server is down.</p>")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
