#!/usr/bin/env python3
# Mock for CVE-2020-12641 — Roundcube Webmail im_convert_path / im_identify_path
# command injection, reachable through a still-enabled web installer.
#
# Pages follow the real Roundcube 1.3/1.4 markup the feed keys on:
#   installer/index.php?_step=1  <title>Roundcube Webmail Installer</title> +
#                                <ol id="progress"> (enabled) or the
#                                "The installer is disabled!" page
#   ?_task=login                 rcmail.set_env({... "rcversion":10403 ...}) (1.4+)
#   CHANGELOG                    "CHANGELOG Roundcube Webmail\n===...\n\nRELEASE x.y.z"
#
# ROUNDCUBE_MODE:
#   vuln            1.4.3, installer enabled, version from rcversion         → finding
#   vuln_changelog  1.3.10 under /roundcube, no rcversion, CHANGELOG served  → finding
#   patched         1.4.4, installer still enabled (fixed version)           → clean
#   disabled        1.4.3, installer disabled page                           → clean
#   echo            generic honeypot: 200 on every path, echoes the request  → clean
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ROUNDCUBE_MODE", "patched")

VERSIONS = {
    "vuln": "1.4.3",
    "vuln_changelog": "1.3.10",
    "patched": "1.4.4",
    "disabled": "1.4.3",
}
VERSION = VERSIONS.get(MODE, "1.4.4")
BASE = "/roundcube" if MODE == "vuln_changelog" else ""

INSTALLER_HEAD = (
    '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN"\n'
    '\t"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">\n'
    '<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en" lang="en">\n'
    "<head>\n<title>Roundcube Webmail Installer</title>\n"
    '<meta name="Robots" content="noindex,nofollow" />\n'
    '<link rel="stylesheet" type="text/css" href="styles.css" />\n'
    "</head>\n\n<body>\n\n<div id=\"banner\">\n"
    '  <div class="banner-logo"><a href="http://roundcube.net"><img src="images/roundcube_logo.png" '
    'width="210" height="55" border="0" alt="Roundcube - open source webmail software" /></a></div>\n'
    "</div>\n\n<div id=\"content\">\n\n"
)

INSTALLER_ENABLED = INSTALLER_HEAD + (
    "<h1>Roundcube Webmail Installer</h1>\n\n"
    '<ol id="progress">\n'
    '<li class="step2 current"><a href="./index.php?_step=1">Check environment</a></li>'
    '<li class="step3"><a href="./index.php?_step=2">Create config</a></li>'
    '<li class="step4"><a href="./index.php?_step=3">Test config</a></li></ol>\n\n'
    '<form action="index.php" method="get">\n'
    "<p>First let's check your local environment and find out if everything Roundcube needs is available.</p>\n"
    "<h3>Checking PHP version</h3>\n"
    '<div class="success">Version:  OK(PHP 7.3.31 detected)</div>\n'
    "</form>\n</div>\n</body>\n</html>\n"
)

INSTALLER_DISABLED = INSTALLER_HEAD + (
    '<h2 class="error">The installer is disabled!</h2>'
    "<p>To enable it again, set <tt>$config['enable_installer'] = true;</tt> in "
    "RCUBE_CONFIG_DIR/config.inc.php</p></div></body></html>"
)


def rcversion(ver):
    a, b, c = (int(x) for x in ver.split("."))
    return a * 10000 + b * 100 + c


def login_page():
    env = '{"task":"login","standard_windows":false,"locale":"en_US","devel_mode":null'
    if VERSION.startswith("1.4"):
        env += ',"rcversion":%d' % rcversion(VERSION)
    env += ',"cookie_domain":"","cookie_path":"/","cookie_secure":false,"request_token":"x"}'
    return (
        "<!DOCTYPE html>\n<html lang=\"en\"><head><title>Roundcube Webmail :: Welcome to Roundcube Webmail</title>\n"
        '<script type="text/javascript">\n\nvar rcmail = new rcube_webmail();\n'
        "rcmail.set_env(" + env + ");\n</script>\n</head>\n"
        '<body class="task-login action-none"><div id="layout">'
        '<form name="loginform" method="post" action="./?_task=login">'
        '<input type="hidden" name="_task" value="login">'
        "</form></div></body></html>\n"
    )


def changelog():
    return (
        "CHANGELOG Roundcube Webmail\n===========================\n\n"
        "RELEASE %s\n--------------\n- Fix something (#1234)\n" % VERSION
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _echo(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        raw = self.requestline + "\r\n" + str(self.headers) + "\r\n" + body.decode("latin-1")
        out = (
            "<html><body><pre>" + raw + "</pre>\n"
            + urllib.parse.unquote_plus(urllib.parse.unquote(raw))
            + "</body></html>"
        )
        self._send(200, out.encode("latin-1", "replace"))

    def do_GET(self):
        if MODE == "echo":
            self._echo()
            return
        path = self.path.split("?", 1)[0]
        if path in (BASE + "/installer/index.php", BASE + "/installer/"):
            self._send(200, INSTALLER_DISABLED if MODE == "disabled" else INSTALLER_ENABLED)
        elif path in (BASE + "/", BASE + "/index.php") or (BASE and path == BASE):
            self._send(200, login_page())
        elif path == BASE + "/CHANGELOG" and MODE == "vuln_changelog":
            # 1.3 exposes no version in pages; CHANGELOG is served when the stock
            # .htaccess is not honoured.
            self._send(200, changelog(), "text/plain")
        else:
            self._send(404, "Not Found", "text/plain")

    def do_POST(self):
        if MODE == "echo":
            self._echo()
        else:
            self._send(404, "Not Found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
