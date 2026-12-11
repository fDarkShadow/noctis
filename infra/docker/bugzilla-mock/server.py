#!/usr/bin/env python3
"""Bugzilla mock — CVE-2010-2756 (group-based pronouns in the search interface).

Bugzilla 2.19.1 – 3.2.7 / 3.4.7 / 3.6.1 / 3.7.2 let any user (anonymous too) use
`%group.<name>%` as the value of a reporter / assigned_to / qa_contact / cc search
term: an existing group name is accepted (the search runs), an unknown one is
rejected with "The group you specified, <name>, is not valid here." — an oracle for
group names, and the search itself reveals group memberships. The fixed releases
also require the searcher to be a member of the group, so every group name
(including the always present "admin") is rejected for an anonymous user.

BUGZILLA_MODE
  vuln    : "admin" runs the search (Bug List), any other group is rejected.
  patched : every group name is rejected (user is not in the group).
  (CVE-2012-4747) vuln serves the Perl source of /extensions/create.pl, patched
  answers 403 for the extensions directory; blanket answers every path alike.
  (CVE-2013-0785) /show_bug.cgi reflects the id parameter raw (vuln) or escaped
  (patched) in its error page.
  blanket : a catch-all page that says "Bug List" for every request (honeypot).
BUGZILLA_DIR
  Install prefix ("" or "/bugzilla").
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from html import escape
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("BUGZILLA_MODE", "patched")
DIR = os.environ.get("BUGZILLA_DIR", "")

LIST_PAGE = (
    "<!DOCTYPE html><html><head><title>Bug List</title></head><body>"
    "<h1>Bug List</h1><p>Zarro Boogs found.</p></body></html>"
)


CREATE_PL = """#!/usr/bin/perl -w
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0.

use strict;
use lib qw(. lib);

use Bugzilla;
use Bugzilla::Constants;
use File::Basename;

my $base_dir = bz_locations()->{'extensionsdir'};
print "Creating extension skeleton in $base_dir\n";
"""


def error_page(group):
    return (
        "<!DOCTYPE html><html><head><title>Invalid group name</title></head><body>"
        "<div id=\"error_msg\" class=\"throw_error\">"
        "The group you specified, %s, is not valid here.</div></body></html>"
        % escape(group)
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

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "blanket":
            self._send(200, LIST_PAGE)
            return
        if u.path.startswith(DIR + "/extensions/"):
            if MODE == "vuln" and u.path == DIR + "/extensions/create.pl":
                self._send(200, CREATE_PL, "text/plain")
            elif MODE == "vuln":
                self._send(404, "Not found")
            else:
                self._send(403, "Forbidden")
            return
        if u.path == DIR + "/show_bug.cgi":
            # CVE-2013-0785: vuln reflects id raw in the invalid-format error page,
            # patched HTML-escapes it.
            bug_id = (parse_qs(u.query).get("id") or [""])[0]
            shown = bug_id if MODE == "vuln" else escape(bug_id)
            self._send(
                200,
                "<!DOCTYPE html><html><head><title>Bugzilla &ndash; Error</title></head><body>"
                "<div id=\"error_msg\" class=\"throw_error\">"
                "Bugzilla could not find a bug with ID <a href=\"show_bug.cgi?id=" + shown
                + "\">" + shown + "</a> in the requested format.</div></body></html>",
            )
            return
        if u.path == DIR + "/buglist.cgi":
            q = parse_qs(u.query)
            value = (q.get("value0-0-0") or [""])[0]
            if value.startswith("%group.") and value.endswith("%") and len(value) > 8:
                group = value[len("%group."):-1]
                if MODE == "vuln" and group == "admin":
                    self._send(200, LIST_PAGE)
                else:
                    self._send(200, error_page(group))
                return
            self._send(200, LIST_PAGE)
            return
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
