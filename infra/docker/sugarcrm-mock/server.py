#!/usr/bin/env python3
"""SugarCRM (SugarSuite) 4.0 beta mock — acceptDecline.php beanFiles[] file
inclusion (CVE-2005-4086 remote, CVE-2005-4087 ../ local).

Real code (acceptDecline.php, SugarSuite-Full-4.0.0beta, register_globals On):

    require_once('include/modules.php');   // $beanList['Leads'] = 'Lead'; ...
    global $sugar_config, $dbconfig, $beanList, $beanFiles;
    ...
    $bean = $beanList[$_REQUEST['module']];
    require_once($beanFiles[$bean]);        // line 87
    $focus = new $bean;                     // fatal: class '1' not found

include/modules.php only adds keys, so beanFiles[1]=<x>&beanList[1]=1&module=1
gives require_once(<x>). 4.0.0 starts both arrays with "= array();" (patched).

SUGAR_MODE:
  vuln        register_globals On, PHP 5.2, allow_url_include On,
              display_errors On: a data: URL runs its PHP code, an http:// URL
              is fetched and included, "../…/etc/passwd" reads the file, other
              values give the require_once() messages.
  nourl       PHP 5.2 defaults: allow_url_include Off (URL wrappers refused
              with a warning quoting the value), magic_quotes_gpc On, errors
              shown. The ../ read still works (nothing is appended).
  silent      PHP 5.2, allow_url_include Off, display_errors Off: only the ../
              file read shows anything.
  nofile      PHP 5.2, allow_url_include Off, open_basedir set (files outside
              the web root refused), errors shown: only the require_once()
              message for a random value shows it.
  php4silent  PHP 4.4, allow_url_fopen On, display_errors Off: only the fetch
              of an http:// URL shows it.
  patched     SugarSuite 4.0.0: the arrays are reset, beanList[1] / beanFiles[1]
              are ignored; module=1 is unknown, require_once('') fails the same
              way on every request.
  blanket     a tarpit printing a passwd file on every acceptDecline.php request.
  honeypot    prints a passwd file when beanFiles[1] ends in etc/passwd,
              whatever folders come before it.
  reflect     another application echoing the raw parameter (and a fake
              require_once( text) on every page.
  catchall    a site answering 200 on every path that fetches any http:// URL
              found in the query string (link-preview / pre-fetching proxy).
SUGAR_OB:   on (default) or off — output_buffering for the display_errors Off
            modes: off flushes the included file before the fatal error, so the
            page keeps a 200; on (or no output) gives an empty-or-file 500.
SUGAR_OS:   linux (default, /etc/passwd) or windows (c:/windows/win.ini).
SUGAR_DIR:  install folder (default /sugarcrm).
"""
import hashlib
import html
import os
import posixpath
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SUGAR_MODE", "patched")
OS = os.environ.get("SUGAR_OS", "linux")
OB = os.environ.get("SUGAR_OB", "on")
SUGAR_DIR = os.environ.get("SUGAR_DIR", "/sugarcrm").rstrip("/")
ROOT = "c:/inetpub/wwwroot" if OS == "windows" else "/var/www"
APP_DIR = ROOT + SUGAR_DIR
SCRIPT = APP_DIR + "/acceptDecline.php"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[files]\r\n"
FILES = {"c:/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}

BEAN_LIST = {"Leads": "Lead", "Contacts": "Contact", "Meetings": "Meeting", "Calls": "Call"}
BEAN_FILES = {"Lead": "modules/Leads/Lead.php", "Contact": "modules/Contacts/Contact.php",
              "Meeting": "modules/Meetings/Meeting.php", "Call": "modules/Calls/Call.php"}

SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")


def fatal_class(bean):
    return ("<br />\n<b>Fatal error</b>:  Class '%s' not found in <b>%s</b> on line <b>88</b><br />\n"
            % (html.escape(bean, quote=False), SCRIPT))


def req_fail(target, reason, php4=False):
    esc = html.escape(target, quote=False)
    if php4:
        return (
            "<br />\n<b>Warning</b>:  main(%s): failed to open stream: %s in <b>%s</b> on line <b>87</b><br />\n"
            "<br />\n<b>Fatal error</b>:  main(): Failed opening required '%s' "
            "(include_path='.:/usr/share/pear') in <b>%s</b> on line <b>87</b><br />\n"
            % (esc, reason, SCRIPT, esc, SCRIPT))
    return (
        "<br />\n<b>Warning</b>:  require_once(%s) [<a href='function.require-once'>function.require-once</a>]: "
        "failed to open stream: %s in <b>%s</b> on line <b>87</b><br />\n"
        "<br />\n<b>Fatal error</b>:  require_once() [<a href='function.require'>function.require</a>]: "
        "Failed opening required '%s' (include_path='.:/usr/share/php') in <b>%s</b> on line <b>87</b><br />\n"
        % (esc, reason, SCRIPT, esc, SCRIPT))


def fetch(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.read(4096).decode("latin-1", "replace")
    except Exception:
        return None


def run_included(text):
    m = SNIPPET.search(text)
    if m:
        return text[: m.start()] + hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest(), True
    return text, False


def local_file(path):
    p = path.replace("\\", "/")
    if OS == "windows":
        low = p.lower()
        if low.startswith("c:"):
            low = low[2:]
        elif not low.startswith("/"):
            low = APP_DIR[2:].lower() + "/" + low
        key = "c:" + posixpath.normpath("/" + low.lstrip("/"))
    else:
        if not p.startswith("/"):
            p = APP_DIR + "/" + p
        key = posixpath.normpath("/" + p.lstrip("/"))
    return FILES.get(key)


def require(target):
    """Output of require_once($target): (text, exited, failed)."""
    php4 = MODE == "php4silent"
    display = MODE in ("vuln", "nourl", "nofile", "patched")
    if MODE == "nourl":
        target = target.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"').replace("\0", "\\0")
    low = target.lower()
    url_include = MODE == "vuln"
    url_fopen = MODE in ("vuln", "php4silent")
    if low.startswith("data:"):
        if url_include:
            text, ex = run_included(target.split(",", 1)[1] if "," in target else "")
            return text, ex, False
        if not display:
            return "", False, True
        if php4:
            return req_fail(target, "No such file or directory", True), False, True
        return ("<br />\n<b>Warning</b>:  require_once() [<a href='function.require-once'>function.require-once</a>]: "
                "data:// wrapper is disabled in the server configuration by allow_url_include=0 in <b>%s</b> on line <b>87</b><br />\n"
                % SCRIPT + req_fail(target, "no suitable wrapper could be found")), False, True
    if low.startswith(("http://", "https://", "ftp://")):
        if url_include or (php4 and url_fopen):
            body = fetch(target)
            if body is None:
                return (req_fail(target, "HTTP request failed!", php4) if display else ""), False, True
            text, ex = run_included(body)
            return text, ex, False
        if not display:
            return "", False, True
        return ("<br />\n<b>Warning</b>:  require_once() [<a href='function.require-once'>function.require-once</a>]: "
                "URL file-access is disabled in the server configuration in <b>%s</b> on line <b>87</b><br />\n"
                % SCRIPT + req_fail(target, "no suitable wrapper could be found")), False, True
    content = None if MODE == "nofile" else local_file(target.split("\0")[0])
    if content is not None:
        return content, False, False
    if MODE == "nofile" and local_file(target.split("\0")[0]) is not None:
        reason = "open_basedir restriction in effect. File(%s) is not within the allowed path(s): (%s)" % (
            html.escape(target, quote=False), ROOT)
        return req_fail(target, reason), False, True
    return (req_fail(target, "No such file or directory", php4) if display else ""), False, True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        files_in = q.get("beanFiles[1]", [None])[0]
        list_in = q.get("beanList[1]", [None])[0]
        module = q.get("module", [""])[0]

        if MODE == "catchall":
            for vals in q.values():
                for v in vals:
                    if v.lower().startswith(("http://", "https://")):
                        fetch(v)
            self._send(200, "<html><body>Welcome</body></html>")
            return

        if MODE == "reflect":
            self._send(200, "<html><body>Unknown page %s<br>require_once(%s) skipped</body></html>"
                       % (html.escape(self.path), html.escape(files_in or "")))
            return

        if parsed.path in (SUGAR_DIR + "/", SUGAR_DIR + "/index.php"):
            self._send(200, "<html><head><title>SugarCRM - Commercial Open Source CRM</title></head>"
                       "<body>Powered By SugarCRM</body></html>")
            return
        if parsed.path != SUGAR_DIR + "/acceptDecline.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return

        if MODE == "blanket":
            self._send(200, PASSWD + fatal_class("1"))
            return
        if MODE == "honeypot":
            body = PASSWD if (files_in or "").split("\0")[0].endswith("etc/passwd") else ""
            self._send(200, body + fatal_class("1"))
            return

        bean_list = dict(BEAN_LIST)
        bean_files = dict(BEAN_FILES)
        if MODE != "patched":
            # register_globals: the request arrays survive include/modules.php.
            if list_in is not None:
                bean_list["1"] = list_in
            if files_in is not None:
                bean_files["1"] = files_in
        bean = bean_list.get(module, "")
        target = bean_files.get(bean, "")

        text, exited, failed = require(target)
        if exited:
            self._send(200, text)
            return
        if not failed:
            # included: then "new $bean" — class '1' does not exist
            text += fatal_class(bean) if MODE in ("vuln", "nourl", "nofile", "patched") else ""
        if MODE in ("vuln", "nourl", "nofile", "patched"):
            self._send(200, text)
        else:
            # display_errors Off: a fatal error gives a 500 (PHP >= 5.2.4) with
            # whatever output buffering still held; with buffering off the
            # included file was already flushed and the page keeps a 200.
            self._send(200 if (OB == "off" and text) else 500, text)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
