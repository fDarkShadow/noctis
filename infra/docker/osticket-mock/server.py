#!/usr/bin/env python3
# Mock for osTicket STS 1.2.x, installed under /osticket/ — the public "open a new
# ticket" form (open.php) stores a ticket attachment as attachments/<ticket>_<name>
# under the web root without checking its type (CVE-2004-0613).
#
#   vuln         : osTicket STS < 1.2.7. GET open.php sets a PHP session cookie and
#                  shows the form with the attachment field; a multipart POST carrying
#                  that cookie opens a ticket, stores the attachment as
#                  /osticket/attachments/<ticket>_<filename> and answers with the
#                  ticket-status login form (hidden login_ticket = ticket number).
#                  A stored .php file is "run" on GET: the mock evaluates the one
#                  statement shape the feed uploads (echo 'X'.(A+B).'Y';
#                  @unlink(__FILE__);) — it prints the computed sum and deletes the
#                  file, like PHP would.
#   vuln_noexec  : same, but the attachments directory does not run PHP: the stored
#                  file comes back as plain text (and stays).
#   patched      : osTicket STS 1.2.7 (FileTypes patch): the ticket is opened, but an
#                  attachment whose extension is not allowed (.php) is refused and
#                  never stored. It also enforces the form's 1 MiB attachment limit
#                  on the server (CVE-2004-0614): a larger one is refused and never
#                  stored. The vulnerable modes store attachments of any size.
import os
import re
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OSTICKET_MODE", "patched")
STORES_PHP = MODE in ("vuln", "vuln_noexec")
EXEC_PHP = MODE == "vuln"
VERSION = "1.2.7" if MODE == "patched" else "1.2.5"

BASE = "/osticket/"
MAX_FILE_SIZE = 1048576
ALLOWED_EXT = (".txt", ".pdf", ".doc", ".gif", ".jpg", ".png", ".zip")

HEADER = (
    "<html><head><title>osTicket :: Support Ticket System</title></head><body>\n"
    "<img src=\"images/logo.jpg\" alt=\"osTicket STS v%s\">\n" % VERSION)
FOOTER = "<div id=\"footer\">Copyright &copy; 2003-2004 osTicket.com</div></body></html>\n"

OPEN_FORM = HEADER + (
    "<h3>Open a new ticket</h3>\n"
    "<form action=\"open.php\" method=\"POST\" enctype=\"multipart/form-data\">\n"
    "Name: <input type=\"text\" name=\"name\"><br>\n"
    "E-Mail: <input type=\"text\" name=\"email\"><br>\n"
    "Phone: <input type=\"text\" name=\"phone\"><br>\n"
    "Help Topic: <select name=\"cat\"><option value=\"4\">Support</option></select><br>\n"
    "Subject: <input type=\"text\" name=\"subject\"><br>\n"
    "Message: <textarea name=\"message\"></textarea><br>\n"
    "Priority: <select name=\"pri\"><option value=\"1\">Normal</option></select><br>\n"
    "<input type=\"hidden\" name=\"MAX_FILE_SIZE\" value=\"1048576\">\n"
    "Attachment: <input type=\"file\" name=\"attachment\"><br>\n"
    "<input type=\"submit\" name=\"submit_x\" value=\"Open Ticket\">\n"
    "</form>\n") + FOOTER

STORE = {}      # url path -> bytes
SESSIONS = set()

PHP_SNIPPET = re.compile(
    rb"<\?php\s+echo\s+'([A-Za-z0-9]*)'\.\((\d+)\+(\d+)\)\.'([A-Za-z0-9]*)';\s*"
    rb"(@unlink\(__FILE__\);)?\s*\?>")


def parse_form(ctype, body):
    m = re.search(r'boundary="?([^";]+)"?', ctype or "")
    if not m:
        return {}, None
    boundary = b"--" + m.group(1).encode()
    fields, upload = {}, None
    for part in body.split(boundary):
        head, sep, data = part.partition(b"\r\n\r\n")
        if not sep:
            continue
        if data.endswith(b"\r\n"):
            data = data[:-2]
        nm = re.search(rb'name="([^"]+)"', head)
        if not nm:
            continue
        fm = re.search(rb'filename="([^"]*)"', head)
        if fm and nm.group(1) == b"attachment":
            upload = (os.path.basename(fm.group(1).decode("latin-1")), data)
        else:
            fields[nm.group(1).decode()] = data.decode("latin-1")
    return fields, upload


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _session(self):
        m = re.search(r"PHPSESSID=([0-9a-f]+)", self.headers.get("Cookie", ""))
        return m.group(1) if m and m.group(1) in SESSIONS else None

    def do_GET(self):
        path = self.path.partition("?")[0]
        if path in (BASE, BASE + "index.php"):
            self._send(200, HEADER + "<a href=\"open.php\">Open a new ticket</a>\n" + FOOTER)
        elif path == BASE + "open.php":
            sid = secrets.token_hex(16)
            SESSIONS.add(sid)
            self._send(200, OPEN_FORM, extra={"Set-Cookie": "PHPSESSID=%s; path=/" % sid})
        elif path in STORE:
            data = STORE[path]
            m = PHP_SNIPPET.search(data) if path.endswith(".php") else None
            if EXEC_PHP and m:
                out = m.group(1) + str(int(m.group(2)) + int(m.group(3))).encode() + m.group(4)
                if m.group(5):
                    del STORE[path]
                self._send(200, out)
            else:
                self._send(200, data, "text/plain")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        path = self.path.partition("?")[0]
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length else b""
        if path != BASE + "open.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        fields, upload = parse_form(self.headers.get("Content-Type"), body)
        if not self._session() or not fields.get("email") or not fields.get("subject"):
            self._send(200, OPEN_FORM.replace("<h3>", "<p class=\"error\">Session expired or required fields missing</p><h3>", 1))
            return
        ticket = str(secrets.randbelow(900000) + 100000)
        note = ""
        if upload and upload[0]:
            name, data = upload
            if not STORES_PHP and len(data) > MAX_FILE_SIZE:
                note = "<p class=\"error\">Attachment rejected: file too large</p>\n"
            elif STORES_PHP or name.lower().endswith(ALLOWED_EXT):
                STORE[BASE + "attachments/%s_%s" % (ticket, name)] = data
            else:
                note = "<p class=\"error\">Attachment rejected: file type not allowed</p>\n"
        self._send(200, HEADER + note + (
            "<p>Support ticket request created. Ticket #%s</p>\n"
            "<form action=\"view.php\" method=\"POST\">\n"
            "<input type=\"hidden\" name=\"login_email\" value=\"%s\">\n"
            "<input type=\"hidden\" name=\"login_ticket\" value=\"%s\">\n"
            "<input type=\"submit\" value=\"Check status\"></form>\n"
            % (ticket, fields.get("email", ""), ticket)) + FOOTER)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
