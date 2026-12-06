#!/usr/bin/env python3
"""Mock for CVE-2010-1602 — Joomla! ZiMB Comment component (com_zimbcomment 0.8.1)
'controller' local file inclusion. Ported alongside OpenVAS NASL
2013/gb_joomla_zimbcomment_mult_vuln.nasl (GPL-2.0-only).

The vulnerable component does, in components/com_zimbcomment/zimbcomment.php:

    if ($controller = JRequest::getVar('controller'))
        require_once(JPATH_COMPONENT.DS.'controllers'.DS.$controller.'.php');

The mock reproduces what that sink does with the request's own `controller` value:

  ZIMBCOMMENT_MODE=vuln        PHP < 5.3.4: the %00 truncates the '.php' suffix, the
                               traversal resolves to a real file and require_once
                               prints it inside the Joomla page (file read).
  ZIMBCOMMENT_MODE=vuln_error  PHP >= 5.3.4 refuses the NUL byte: require_once fails and
                               display_errors prints the fatal error, quoting the
                               attacker-controlled include path (sink proof).
  ZIMBCOMMENT_MODE=patched     the fixed component filters 'controller' like
                               JRequest::getCmd (only [A-Za-z0-9._-]) and checks
                               file_exists() before including it: the page renders normally.
"""
import os
import posixpath
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ZIMBCOMMENT_MODE", "patched")
WEBROOT = "/var/www"
COMPONENT = WEBROOT + "/components/com_zimbcomment"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
    "mysql:x:104:107:MySQL Server,,,:/var/lib/mysql:/bin/false\n"
)
FILES = {"/etc/passwd": PASSWD}
if os.environ.get("ZIMBCOMMENT_OS") == "windows":
    # Windows host: no /etc/passwd, windows/win.ini at the drive root.
    FILES = {"/windows/win.ini": "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n[files]\n"}
CONTROLLERS = {COMPONENT + "/controllers/comment.php"}

HEAD = (
    "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\">\n"
    "<html><head><meta name=\"generator\" content=\"Joomla! 1.5 - Open Source Content Management\" />"
    "<title>Home</title></head><body>\n"
)
FOOT = "<div id=\"footer\">Powered by Joomla!</div></body></html>\n"
COMMENTS = "<div class=\"zimbcomment\"><h3>Comments</h3><p>No comments yet.</p></div>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("X-Powered-By", "PHP/5.2.17" if MODE == "vuln" else "PHP/5.3.10")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _component(self, controller):
        if not controller:
            return COMMENTS
        if MODE == "patched":
            # JRequest::getCmd strips '/', '%00'...; the result is no existing controller,
            # so file_exists() is false and nothing is included.
            return COMMENTS
        path = COMPONENT + "/controllers/" + controller + ".php"
        shown = path.split("\x00", 1)[0]
        if MODE == "vuln" and "\x00" in path:
            target = posixpath.normpath(shown)
            if target in FILES:
                return FILES[target] + COMMENTS
        elif "\x00" not in path and posixpath.normpath(path) in CONTROLLERS:
            return COMMENTS
        # PHP >= 5.3.4 rejects a NUL-byte path outright (no open attempt, so no
        # "failed to open stream" warning); a plain missing file warns first.
        warning = "" if "\x00" in path else (
            "<br />\n<b>Warning</b>:  require_once(" + shown + ") [<a href='function.require-once'>"
            "function.require-once</a>]: failed to open stream: No such file or directory in <b>"
            + COMPONENT + "/zimbcomment.php</b> on line <b>23</b><br />\n"
        )
        return warning + (
            "<br />\n<b>Fatal error</b>:  require_once() [<a href='function.require'>function.require</a>]: "
            "Failed opening required '" + shown + "' (include_path='.:/usr/share/php:/usr/share/pear') "
            "in <b>" + COMPONENT + "/zimbcomment.php</b> on line <b>23</b><br />\n"
        )

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path not in ("/", "/index.php"):
            return self._send(404, "<html><body><h1>404 - Not Found</h1></body></html>")
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        if qs.get("option", [""])[0] != "com_zimbcomment":
            return self._send(200, HEAD + "<h1>Welcome to the Frontpage</h1>\n" + FOOT)
        body = self._component(qs.get("controller", [""])[0])
        if body.lstrip().startswith("<br />") and "Fatal error" in body:
            return self._send(200, body)  # fatal error aborts Joomla before the template
        return self._send(200, HEAD + body + FOOT)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
