#!/usr/bin/env python3
# Mock for phpLDAPadmin welcome.php custom_welcome_page file inclusion
# (CVE-2005-2792 directory traversal, CVE-2005-2793 remote file inclusion).
#
# The real 0.9.6c welcome.php does
#     include './common.php';
#     include './header.php';            // prints the XHTML page head
#     if ( isset($custom_welcome_page) && $custom_welcome_page ) {
#         include_once $custom_welcome_page;
#     } else { ...welcome page... }
# so under PHP register_globals the request parameter custom_welcome_page is
# included: a readable local text file is printed after the page head, an
# http:// URL is fetched (allow_url_fopen) and its reply included. 0.9.7
# removed the branch and always prints the welcome page.
#
# PLA_MODE
#   vuln    : 0.9.6c with register_globals on — the parameter is included.
#   patched : 0.9.7 — the parameter is ignored, the welcome page comes back.
#   blanket : a tarpit printing the page head + /etc/passwd on every request
#             to welcome.php — the feed's absent-file control must keep it
#             from being reported.
#   generic : a non-phpLDAPadmin server that includes the parameter (no
#             phpLDAPadmin page head) — the feed's product gate must keep it
#             from being reported.
# PLA_DIR
#   install path, default "/phpldapadmin" (so the feed's dir loop is
#   exercised); every other path answers 404.
import os
import posixpath
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PLA_MODE", "patched")
DIR = os.environ.get("PLA_DIR", "/phpldapadmin")
DOCROOT = "/var/www/html" + DIR  # welcome.php's own directory (relative includes)

# Benign canned system file (no real secret; root's field is the shadow "x").
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
FILES = {"/etc/passwd": PASSWD}

# header.php output (0.9.6c), without a custom style sheet.
HEAD = (
    '<?xml version="1.0" encoding="utf-8"?>\n\n'
    '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN"\n'
    '    "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">\n'
    '<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en" lang="en" dir="ltr">\n'
    "<head>\n"
    "\t<title>phpLDAPadmin</title>\n"
    '\t<link rel="stylesheet" href="style.css" media="screen" />\n\n'
    '\t<script src="entry_chooser.js" type="text/javascript"></script>\n'
    '\t<script src="ie_png_work_around.js" type="text/javascript"></script>\n'
    '\t<script src="search_util.js" type="text/javascript"></script>\n'
    '\t<script src="generic_utils.js" type="text/javascript"></script>\n'
    '\t<meta http-equiv="content-type" content="text/html; charset=utf-8" />\n'
    "</head>\n"
)
WELCOME = (
    "\n<body>\n<center>\n<br />\n<br />\n<br />\n"
    '<img src="images/logo.jpg" title="phpLDAPadmin logo" alt="phpLDAPadmin logo" /><br />\n'
    "<br />\nUse the menu to the left to navigate\n<br />\n<br />\n<br />\n<br />\n"
    '<a href="documentation.php?view=credits">Credits</a> |\n'
    '<a href="documentation.php?view=changelog">ChangeLog</a> |\n'
    '<a href="donate.php">Donate</a>\n'
    "</center>\n</body>\n</html>\n"
)


def warning(path):
    return (
        "<br />\n<b>Warning</b>:  include_once(%s): failed to open stream: No such file or "
        "directory in <b>%s/welcome.php</b> on line <b>14</b><br />\n"
        "<br />\n<b>Warning</b>:  include_once(): Failed opening '%s' for inclusion "
        "(include_path='.:/usr/share/php') in <b>%s/welcome.php</b> on line <b>14</b><br />\n"
        % (path, DOCROOT, path, DOCROOT)
    )


def include(path):
    if path.lower().startswith(("http://", "https://", "ftp://")):
        try:
            with urllib.request.urlopen(path, timeout=5) as r:  # allow_url_fopen = On
                return r.read().decode("utf-8", "replace")
        except Exception:
            return warning(path)
    p = path if path.startswith("/") else DOCROOT + "/" + path
    content = FILES.get(posixpath.normpath("/" + p.lstrip("/")))
    return warning(path) if content is None else content


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=\"UTF-8\""):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != DIR + "/welcome.php":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        page = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "custom_welcome_page":
                page = v
        if MODE == "blanket":
            self._send(200, HEAD + PASSWD)
        elif MODE == "generic":
            self._send(200, include(page) if page else "<html><body>Welcome</body></html>")
        elif MODE == "vuln" and page:
            self._send(200, HEAD + include(page))
        else:
            self._send(200, HEAD + WELCOME)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
