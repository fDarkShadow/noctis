#!/usr/bin/env python3
"""FitNesse wiki mock — CVE-2014-1216 (COMMAND_PATTERN command execution).

Reproduces the parts of FitNesse the feed drives, with the status codes,
headers and log layouts of the real fitnesse-20140201 / 20161106 jars:

  GET  <root>/                   200, header link <span>FitNesse</span>
  GET  <root>/<Page>?edit        200, edit form with editTime / ticketId
  POST <root>/<Page>             responder=saveData -> 303 Location: <Page>
  GET  <root>/<Page>?test[&nohistory=true]  200, runs the page's COMMAND_PATTERN
  GET  <root>/<Page>?test&format=xml        XML report, <stdOut> on layout "new"
  GET  <root>/ErrorLogs.<Page>   process log of an HTML run (layout "old", <= 2014)
  GET  <root>/<Page>?executionLog from the test history (layout "new", 2016+,
                                 not written with nohistory); 400 on "old"
  POST <root>/<Page>?deletePage  confirmed=Yes -> 303, page removed

Nothing is executed: the command line FitNesse would start is rebuilt and
the two shapes the feed sends are evaluated in Python
  sh -c echo$IFS"NOCTIS"$((A+B)) ...          -> "NOCTIS<A+B>\\n"   (linux)
  cmd /c set/a A+B&echo.NOCTIS&rem ...        -> "<A+B>NOCTIS\\r\\n" (windows)
Any other program fails the way a missing program does.

Environment:
  FITNESSE_MODE    vuln (default) | patched (FitNesse started with -a/-f and
                   secure-write + secure-test on the root page: the edit form
                   still opens, save / test / delete answer 401 — as the real
                   20140201 jar does) | locked (401 on the edit form too) |
                   echo (pages and logs work, but the test process never
                   runs: the log only shows the command line)
  FITNESSE_LAYOUT  old (ErrorLogs page, default) | new (?executionLog)
  FITNESSE_OS      linux (default) | windows
  FITNESSE_ROOT    context root, "" (default) or e.g. "/fitnesse"
"""
import html
import os
import re
import time
import random
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("FITNESSE_MODE", "vuln")
LAYOUT = os.environ.get("FITNESSE_LAYOUT", "old")
OS_NAME = os.environ.get("FITNESSE_OS", "linux")
ROOT = os.environ.get("FITNESSE_ROOT", "").rstrip("/")
VERSION = "v20140201" if LAYOUT == "old" else "v20161106"

PAGES = {}  # name -> content
LOGS = {}   # name -> dict(command, stdout, error): ErrorLogs pages (<= 2014)
HISTORY = {}  # name -> same: test history (2016+), skipped with nohistory=true

LIN_RE = re.compile(r'^echo\$IFS"NOCTIS"\$\(\((\d+)\+(\d+)\)\)$')
WIN_RE = re.compile(r'^set/a (\d+)\+(\d+)&echo\.NOCTIS&rem( |$)')
DEFINE_RE = re.compile(r"!define\s+(\w+)\s+\{([^}]*)\}")


def page_html(title, article):
    return (
        "<!DOCTYPE html>\n<html>\n <head>\n  <title>%s</title>\n </head>\n <body>\n"
        '<header><a href="%s/FrontPage" id="art_niche"><span>FitNesse</span></a></header>\n'
        "  <article>\n%s\n  </article>\n </body>\n</html>\n"
        % (html.escape(title), ROOT, article)
    )


def run_command(content):
    """Return (command line, stdout, error) for a ?test run of `content`."""
    defs = dict(DEFINE_RE.findall(content))
    pattern = defs.get("COMMAND_PATTERN", "java -cp fitnesse-standalone.jar:%p %m")
    runner = defs.get("TEST_RUNNER", "fit.FitServer")
    cmdline = pattern.replace("%p", "classes").replace("%m", runner) + " localhost 40123 3863"
    argv = cmdline.split()
    if MODE == "echo":
        return cmdline, "", ""
    if OS_NAME == "linux" and len(argv) >= 3 and argv[0] == "sh" and argv[1] == "-c":
        m = LIN_RE.match(argv[2])
        if m:
            return cmdline, "NOCTIS%d\n" % (int(m.group(1)) + int(m.group(2))), ""
        return cmdline, "", "sh: 1: %s: not found\n" % argv[2]
    if OS_NAME == "windows" and len(argv) >= 3 and argv[0].lower() in ("cmd", "cmd.exe") and argv[1].lower() == "/c":
        m = WIN_RE.match(" ".join(argv[2:]))
        if m:
            return cmdline, "%dNOCTIS\r\n" % (int(m.group(1)) + int(m.group(2))), ""
        return cmdline, "", "'%s' is not recognized as an internal or external command\r\n" % argv[2]
    return cmdline, "", 'Cannot run program "%s": error=2, No such file or directory' % argv[0]


def log_html(name, log):
    rows = (
        "<table>\n\t<tr>\n\t\t<td><b>Test Page: </b></td>\n\t\t<td>.%s</td>\n\t</tr>\n"
        "\t<tr>\n\t\t<td><b>Command: </b></td>\n\t\t<td>%s</td>\n\t</tr>\n"
        "\t<tr>\n\t\t<td><b>Exit code: </b></td>\n\t\t<td>%d</td>\n\t</tr>\n</table>\n"
        % (name, html.escape(log["command"]), 0 if log["stdout"] else 1)
    )
    out = rows
    if log["stdout"]:
        out += "<br/><hr/>\n<br/><b>Standard Output:</b><br/><pre> %s </pre>\n" % html.escape(log["stdout"])
    if log["error"]:
        out += "<br/><hr/>\n<br/><b>Standard Error:</b><br/><pre> %s </pre>\n" % html.escape(log["error"])
    return "<br/><h3>fit:%s</h3>\n%s" % (html.escape(log["command"]), out)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def version_string(self):
        return "FitNesse-" + VERSION

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _unauthorized(self):
        self._send(401, page_html("Unauthorized", "<p>You are not authorized to access this resource.</p>"),
                   extra={"WWW-Authenticate": "Basic realm=\"FitNesse\""})

    def _target(self):
        parts = urlsplit(self.path)
        path, query = parts.path, parts.query
        if ROOT:
            if path != ROOT and not path.startswith(ROOT + "/"):
                return None, query
            path = path[len(ROOT):]
        return path.lstrip("/"), query

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        form = {}
        for pair in raw.split("&"):
            if "=" in pair:
                k, v = pair.split("=", 1)
                form[unquote_plus(k)] = unquote_plus(v)
        return form

    def _not_found(self, name):
        self._send(404, page_html("Page doesn't exist", "<p>The requested page %s doesn't exist.</p>" % html.escape(name)))

    def do_GET(self):
        name, query = self._target()
        if name is None:
            self._send(404, "Not found", "text/plain")
            return
        if name in ("", "FrontPage") and not query:
            self._send(200, page_html("FrontPage", "<p>Welcome to FitNesse!</p>"))
            return
        if query == "edit":
            if MODE == "locked":
                self._unauthorized()
                return
            form = (
                '<form method="post" action="%s" name="f">\n'
                ' <input type="hidden" name="editTime" value="%d"/>\n'
                ' <input type="hidden" name="ticketId" value="%d"/>\n'
                ' <input type="hidden" name="responder" value="saveData"/>\n'
                ' <textarea name="pageContent">%s</textarea>\n'
                ' <input type="submit" name="save" value="Save"/>\n</form>'
                % (html.escape(name), int(time.time() * 1000), random.randint(-(2 ** 62), 2 ** 62),
                   html.escape(PAGES.get(name, "!contents -R2 -g -p -f -h")))
            )
            self._send(200, page_html("Edit: " + name, form))
            return
        params = query.split("&") if query else []
        if params and params[0] == "test":
            if MODE in ("patched", "locked"):
                self._unauthorized()
                return
            if name not in PAGES:
                self._not_found(name)
                return
            cmd, out, err = run_command(PAGES[name])
            log = {"command": cmd, "stdout": out, "error": err}
            if "format=xml" in params:
                # XML report: carries the process output on 2016+ builds only;
                # 2014 builds write neither stdOut nor an ErrorLogs page here.
                xml = ('<?xml version="1.0"?>\n<testResults>\n  <FitNesseVersion>%s</FitNesseVersion>\n'
                       '  <rootPath>%s</rootPath>\n' % (VERSION, name))
                if LAYOUT == "new":
                    xml += ('  <executionLog>\n    <testSystem>fit:fit.FitServer</testSystem>\n'
                            '    <command>%s</command>\n    <exitCode>0</exitCode>\n'
                            '    <stdOut>%s</stdOut>\n    <stdErr>%s</stdErr>\n  </executionLog>\n'
                            % (html.escape(cmd), html.escape(out), html.escape(err)))
                xml += "</testResults>\n"
                self._send(200, xml, "text/xml")
                return
            if LAYOUT == "old":
                LOGS[name] = log
            elif "nohistory=true" not in params:
                HISTORY[name] = log
            body = page_html("Test Results: " + name,
                             '<div id="test-summary">0 right, 0 wrong, 0 ignored, 1 exceptions</div>\n'
                             '<span id="test-action"><a href="ErrorLogs.%s" class="fail">Tests Executed OK</a></span>'
                             % html.escape(name))
            self._send(200, body)
            return
        if query == "executionLog":
            # 2016+: served from the test history file, absent with nohistory.
            if LAYOUT == "old":
                self._send(400, page_html("Bad Request", "<p>No responder for executionLog</p>"))
                return
            log = HISTORY.get(name)
            if not log:
                self._send(200, page_html("Execution Log", "<p>No execution log available.</p>"))
                return
            body = (
                "<table>\n <tr>\n  <th>Command:</th><td>%s</td>\n </tr>\n</table>\n"
                % html.escape(log["command"])
            )
            if log["stdout"]:
                body += "<hr/>\n<h4>Standard Output:</h4>\n<pre>%s</pre>\n" % html.escape(log["stdout"])
            if log["error"]:
                body += "<hr/>\n<h4>Internal Exception:</h4>\n<pre>%s</pre>\n" % html.escape(log["error"])
            self._send(200, page_html("Execution Log", body))
            return
        if name.startswith("ErrorLogs."):
            page = name[len("ErrorLogs."):]
            if LAYOUT == "old" and page in LOGS:
                self._send(200, page_html(name, log_html(page, LOGS[page])))
                return
            self._not_found(name)
            return
        if not query and name in PAGES:
            self._send(200, page_html(name, "<pre>%s</pre>" % html.escape(PAGES[name])))
            return
        self._not_found(name)

    def do_POST(self):
        name, query = self._target()
        if name is None:
            self._send(404, "Not found", "text/plain")
            return
        form = self._form()
        if MODE in ("patched", "locked"):
            self._unauthorized()
            return
        if query == "deletePage":
            if form.get("confirmed", "").lower() == "yes":
                PAGES.pop(name, None)
                if name.startswith("ErrorLogs."):
                    LOGS.pop(name[len("ErrorLogs."):], None)
            self._send(303, "", extra={"Location": ROOT + "/root"})
            return
        if form.get("responder") == "saveData" and "pageContent" in form and name:
            PAGES[name] = form["pageContent"]
            self._send(303, "", extra={"Location": ROOT + "/" + name})
            return
        self._send(400, page_html("Bad Request", "<p>Bad request</p>"))


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
