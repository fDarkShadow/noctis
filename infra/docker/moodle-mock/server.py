#!/usr/bin/env python3
"""Moodle 1.4.x mock — forum view.php search XSS (CVE-2004-1424) + footer release.

Moodle <= 1.4.2 mod/forum/view.php prints the raw `search` parameter into the
search box (<input name=search ... value="$search">); magic_quotes_gpc only adds
a backslash before quotes. 1.4.3 reads it through optional_param() whose
PARAM_CLEAN strips tags. The front page footer reads
<a title="moodle $CFG->release ($CFG->version)" href="http://moodle.org/" ...>.

MOODLE_MODE:
  vuln          release 1.4.2, forum search reflected raw (magic-quoted)
  vuln141       release 1.4.1, forum search reflected raw
  version_only  release 1.4.1, no forum with the probed ids (error page)
  patched       release 1.4.3, forum search tag-stripped
  echo          not Moodle: a catch-all 200 page echoing the decoded URL raw
MOODLE_DIR:     install dir (default "" = web root, e.g. /moodle)
MOODLE_FORUM:   id of the site news forum (default 1)
MOODLE_RELEASE: overrides the footer release, e.g. "1.3.5" (VERSION too)

1.8/1.9 front page (CVE-2009-4297 version feed): print_footer('home') emits
<div class="sitelink"><a title="Moodle $CFG->release" href="http://moodle.org/">.
  v19           release "1.9.6 (Build: 20091021)" (override with MOODLE_RELEASE,
                e.g. "1.8.10 (2007021590)", "1.9.5+ (Build: 20090930)")
  v19decoy      the release only in the page body, footer link has no version
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote

from mocklib import serve

MODE = os.environ.get("MOODLE_MODE", "patched")
BASE = os.environ.get("MOODLE_DIR", "").rstrip("/")
FORUM = os.environ.get("MOODLE_FORUM", "1")

RELEASES = {
    "vuln": ("1.4.2", "2004083125"),
    "vuln141": ("1.4.1", "2004083101"),
    "version_only": ("1.4.1", "2004083101"),
    "patched": ("1.4.3", "2004083130"),
}
RELEASE, VERSION = RELEASES.get(MODE, ("1.4.3", "2004083130"))
RELEASE = os.environ.get("MOODLE_RELEASE", RELEASE)
VERSION = os.environ.get("MOODLE_VERSION", VERSION)

HEAD = """<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">
<html dir="ltr">
<head>
<meta http-equiv="content-type" content="text/html; charset=iso-8859-1" />
<meta name="keywords" content="moodle, %s " />
<title>%s</title>
<link rel="stylesheet" type="text/css" href="%s/theme/standard/styles.php" />
</head>
<body bgcolor="#FAFAFA">
"""

FOOTER_HOME = """<p align="center"><a title="moodle %s (%s)" href="http://moodle.org/" target="_blank">
<br /><img width="100" height="30" src="pix/moodlelogo.gif" border="0" /></a></p>
</body></html>
"""

FOOTER = """<center><font size="1">You are not logged in. (<a target="_top" href="%s/login/index.php">Login</a>)</font></center>
<center><a target="_top" href="%s/">Home</a></center>
</body></html>
"""


def magic_quotes(s):
    return s.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')


def strip_tags(s):
    return re.sub(r"<[^>]*>?", "", s)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Server", "Apache/1.3.33 (Unix) PHP/4.3.10")
        self.send_header("X-Powered-By", "PHP/4.3.10")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _not_found(self):
        self._send(404, "<html><head><title>404 Not Found</title></head><body>"
                        "<h1>Not Found</h1><p>The requested URL was not found on this server.</p></body></html>")

    def _error(self, msg):
        body = HEAD % ("Site", "Error", BASE)
        body += '<table width="100%%" border="0"><tr><td><p align="center"><font color="red">%s</font></p>' % msg
        body += '<center><a href="%s/">Continue</a></center></td></tr></table>' % BASE
        body += FOOTER % (BASE, BASE)
        self._send(200, body)

    def do_GET(self):
        u = urlsplit(self.path)
        path = u.path
        q = parse_qs(u.query, keep_blank_values=True)

        if MODE == "echo":
            self._send(200, "<html><body>You asked for %s</body></html>" % unquote(self.path))
            return

        if MODE in ("v19", "v19decoy") and (path in (BASE + "/", BASE + "/index.php") or (BASE and path == BASE)):
            rel = os.environ.get("MOODLE_RELEASE", "1.9.6 (Build: 20091021)")
            body = HEAD % ("Site", "Moodle Site", BASE)
            body += '<table width="100%"><tr><td><h2>Site news</h2>'
            if MODE == "v19decoy":
                body += "<p>We run Moodle %s here.</p></td></tr></table>" % rel
                body += ('<div class="sitelink"><a title="Moodle" href="http://moodle.org/">'
                         '<img style="width:100px;height:30px" src="pix/moodlelogo.gif" alt="moodlelogo" /></a></div>')
            else:
                body += "</td></tr></table>"
                body += ('<div class="sitelink"><a title="Moodle %s" href="http://moodle.org/">'
                         '<img style="width:100px;height:30px" src="pix/moodlelogo.gif" alt="moodlelogo" /></a></div>') % rel
            body += "</body></html>"
            self._send(200, body)
            return

        if path in (BASE + "/", BASE + "/index.php") or (BASE and path == BASE):
            body = HEAD % ("Site", "Moodle Site", BASE)
            body += '<table width="100%"><tr><td><h2>Site news</h2>'
            body += '<a href="%s/mod/forum/view.php?f=%s">Site news</a></td></tr></table>' % (BASE, FORUM)
            body += FOOTER_HOME % (RELEASE, VERSION)
            self._send(200, body)
            return

        if path == BASE + "/mod/forum/view.php":
            f = q.get("f", [""])[0]
            fid = q.get("id", [""])[0]
            if not f and not fid:
                self._error("Must specify a course module or a forum ID")
                return
            if MODE == "version_only" or (f and f != FORUM):
                self._error("Forum ID was incorrect or no longer exists")
                return
            search = q.get("search", [""])[0]
            if MODE == "patched":
                search = strip_tags(search)
            search = magic_quotes(search)
            form = ('<table border=0 cellpadding=0 cellspacing=0><tr><td nowrap>'
                    '<form name=search action="%s/mod/forum/search.php">'
                    '<font size="-1"><input name=search type=text size=15 value="%s">'
                    '<input value="Search forums" type=submit></font>'
                    '<input name=id type=hidden value="1"></form></td></tr></table>') % (BASE, search)
            body = HEAD % ("Site", "Site: Site news", BASE)
            body += '<table width="100%%"><tr><td>%s</td></tr></table>' % form
            body += "<p>There are no discussion topics yet in this forum</p>"
            body += FOOTER % (BASE, BASE)
            self._send(200, body)
            return

        self._not_found()

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
