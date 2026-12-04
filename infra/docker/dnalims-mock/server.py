#!/usr/bin/env python3
# Mock for the dnaTools dnaLIMS web interface — CVE-2017-6526 (unauthenticated
# POST to the sysAdmin.cgi web shell) and CVE-2017-6527 (NUL-terminated
# traversal in viewAppletFsa.cgi seqID).
#
# Env DNALIMS_MODE:
#   vuln            sysAdmin.cgi runs executeCmdData without a session and
#                   shows the command and its output; viewAppletFsa.cgi opens
#                   /home/dna/spool/fsa/<seqID>.fsa, cut at the first NUL.
#   traversal_only  the web shell asks for a login (patched), the traversal
#                   is still open — proves the CVE-2017-6527 branch alone.
#   reflect         not exploitable; sysAdmin.cgi echoes the command it was
#                   given (">expr a + b<") without running it, and
#                   viewAppletFsa.cgi echoes seqID in its error page.
#   patched         (default) sysAdmin.cgi without a session -> login page;
#                   seqID must be a sample id (digits and dashes).
#
# The "shell" is a tiny simulator: it only understands `id`, `echo …` and
# `expr <n> + <n>`. The file system is an in-memory dict. No subprocess,
# os.system, exec, eval or disk I/O.
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("DNALIMS_MODE", "patched")
SHELL_OPEN = MODE == "vuln"
TRAVERSAL_OPEN = MODE in ("vuln", "traversal_only")

FSA_DIR = "/home/dna/spool/fsa/"
FILES = {
    "/etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "bin:x:1:1:bin:/bin:/sbin/nologin\n"
        "apache:x:48:48:Apache:/var/www:/sbin/nologin\n"
        "dna:x:500:500:dnaLIMS:/home/dna:/bin/bash\n"
    ),
    FSA_DIR + "7415-7.fsa": "ABIF\x00\x65fsa-sample-7415-7",
}

HEAD = ("<html><head><title>dnaLIMS - %s</title></head><body>\n"
        "<h2>dnaTools dnaLIMS</h2>\n")
LOGIN = (HEAD % "Login") + (
    "<form method=\"post\" action=\"/cgi-bin/dna/login.cgi\">\n"
    "User: <input name=\"username\"> Password: <input type=\"password\" name=\"password\">\n"
    "<input type=\"submit\" value=\"Login\"></form>\n"
    "<p>Please log in to access the system administration page.</p>\n</body></html>\n")


def run_cmd(cmd):
    cmd = cmd.strip()
    if cmd == "id":
        return "uid=48(apache) gid=48(apache) groups=48(apache)"
    if cmd == "echo" or cmd.startswith("echo "):
        return cmd[4:].strip()
    m = re.fullmatch(r"expr\s+(\d+)\s+\+\s+(\d+)", cmd)
    if m:
        return str(int(m.group(1)) + int(m.group(2)))
    return "sh: %s: command not found" % cmd.split()[0] if cmd else ""


def html_escape(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def shell_page(cmd, output):
    return (HEAD % "System Administration") + (
        "<form method=\"post\" action=\"/cgi-bin/dna/sysAdmin.cgi\">\n"
        "<input type=\"hidden\" name=\"Action\" value=\"executeCmd\">\n"
        "Command: <input name=\"executeCmdData\" value=\"\">\n"
        "<input type=\"submit\" value=\"Execute\"></form>\n"
        "<p>Command executed: <b>%s</b></p>\n"
        "<textarea name=\"output\" rows=\"20\" cols=\"100\">%s</textarea>\n"
        "</body></html>\n") % (html_escape(cmd), html_escape(output))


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

    def _fsa(self, query):
        # Raw query: keep %00 until we decode it ourselves.
        raw = ""
        for part in query.split("&"):
            if part.startswith("seqID="):
                raw = part[len("seqID="):]
        seq = unquote(raw)
        if not TRAVERSAL_OPEN:
            if not re.fullmatch(r"[0-9]+-[0-9]+", seq):
                if MODE == "reflect":
                    return self._send(200, (HEAD % "FSA Viewer") +
                                      "<p>No FSA file for sample %s</p></body></html>\n" % seq)
                return self._send(400, (HEAD % "FSA Viewer") +
                                  "<p>Invalid sample id</p></body></html>\n")
        path = FSA_DIR + seq
        if "\x00" in path:
            path = path.split("\x00", 1)[0]
        else:
            path += ".fsa"
        path = posixpath.normpath(path)
        data = FILES.get(path)
        if data is None:
            return self._send(404, (HEAD % "FSA Viewer") +
                              "<p>File not found</p></body></html>\n")
        page = ((HEAD % "FSA Viewer") +
                "<applet code=\"FsaViewer.class\" archive=\"/dna/FsaViewer.jar\" width=\"800\" height=\"600\">\n"
                "<param name=\"fsa\" value=\"%s\">\n</applet>\n<pre>%s</pre>\n</body></html>\n"
                % (html_escape(seq.split("\x00")[0]), data))
        return self._send(200, page)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/cgi-bin/dna/viewAppletFsa.cgi":
            return self._fsa(u.query)
        if u.path in ("/", "/cgi-bin/dna/sysAdmin.cgi", "/cgi-bin/dna/login.cgi"):
            return self._send(200, LOGIN)
        return self._send(404, "Not found", "text/plain")

    def do_POST(self):
        u = urlsplit(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if u.path != "/cgi-bin/dna/sysAdmin.cgi":
            return self.do_GET()
        cmd = form.get("executeCmdData", [""])[0]
        action = form.get("Action", [""])[0]
        if SHELL_OPEN and action == "executeCmd":
            return self._send(200, shell_page(cmd, run_cmd(cmd)))
        if MODE == "reflect" and action == "executeCmd":
            return self._send(200, shell_page(cmd, "Permission denied: administrator session required"))
        return self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
