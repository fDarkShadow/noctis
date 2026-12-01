#!/usr/bin/env python3
import os, re, ssl, threading, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("SAP_NW_MODE", "patched") == "vuln"
# CVE-2016-1910 / CVE-2016-2388: "0" simulates a system where the Instant
# Messaging chat component is not deployed (only the Universal Worklist app).
CHAT_DEPLOYED = os.environ.get("SAP_NW_CHAT", "1") != "0"
# "0" makes the Universal Worklist app reachable only via /webdynpro/dispatcher/.
JWF_RESOURCES = os.environ.get("SAP_NW_JWF_RESOURCES", "1") != "0"

WD_CHAT = "/webdynpro/resources/sap.com/tc~rtc~coll.appl.rtc~wd_chat/Chat"
WD_JWF = (
    "/webdynpro/resources/sap.com/tc~eu~jwf~wdgp/JWFTestAddAssignees",
    "/webdynpro/dispatcher/sap.com/tc~eu~jwf~wdgp/com.sap.workflow.wdgp.general.test.JWFTestAddAssignees",
)

CHAT_PAGE = (
    "<html><head><title>Instant Messaging</title></head><body>"
    "<form id=\"sap.client.SsrClient.form\" action=\"" + WD_CHAT + "?sap-wd-cltwndid=WID1\">"
    "<input type=\"hidden\" name=\"sap-wd-cltwndid\" value=\"WID1\">"
    "<span>Chat</span><button>Add Participant</button><button>Send</button>"
    "</form></body></html>"
)

JWF_PAGE = (
    "<html><head><title>JWFTestAddAssignees</title></head><body>"
    "<form id=\"sap.client.SsrClient.form\" action=\"?sap-wd-cltwndid=WID2\">"
    "<input type=\"hidden\" name=\"sap-wd-cltwndid\" value=\"WID2\">"
    "<span>Search users</span><button>Add Assignees</button>"
    "</form></body></html>"
)


def logon_page(app_path):
    # A patched AS Java renders the UME logon screen in place (200) for an
    # application that requires authentication — it echoes the app URL.
    return (
        "<html><head><title>SAP NetWeaver Portal</title></head><body>"
        "<form name=\"logonForm\" action=\"" + app_path + "\" method=\"post\">"
        "<input type=\"hidden\" name=\"sap-system-login\" value=\"on\">"
        "<div id=\"logon_preview\">User <input name=\"j_username\"> "
        "Password <input type=\"password\" name=\"j_password\"></div>"
        "<input type=\"hidden\" name=\"sap-wd-cltwndid\" value=\"WID0\">"
        "<button>Log On</button></form></body></html>"
    )

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(length).decode("latin-1") if length else ""

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == WD_CHAT or path in WD_JWF:
            if path == WD_CHAT:
                deployed = CHAT_DEPLOYED
            elif path == WD_JWF[0]:
                deployed = JWF_RESOURCES
            else:
                deployed = True
            if not deployed:
                self._send(404, "Application not found", "text/html")
            elif not VULN_MODE:
                self._send(200, logon_page(path), "text/html; charset=utf-8")
            elif path == WD_CHAT:
                self._send(200, CHAT_PAGE, "text/html; charset=utf-8")
            else:
                self._send(200, JWF_PAGE, "text/html; charset=utf-8")
        elif self.path.startswith("/developmentserver/"):
            if VULN_MODE:
                self._send(200, "SAP NetWeaver Visual Composer developmentserver endpoint")
            else:
                self._send(403, "Forbidden")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        if self.path.startswith("/developmentserver/metadatauploader"):
            if not VULN_MODE:
                self._read_body()
                self._send(403, "Forbidden")
                return
            body = self._read_body()
            m = re.search(r'https?://[^\s\r\n"\'\\]+', body)
            if m:
                url = m.group(0)
                threading.Thread(target=_fetch_url, args=(url,), daemon=True).start()
            self._send(200, "FAILED\nCause: com.sap.cts.metadata.validation.MetadataValidationException")
        else:
            self._send(404, "Not found")

def _fetch_url(url):
    try:
        urllib.request.urlopen(url, timeout=10)
    except Exception:
        pass


if __name__ == "__main__":
    serve(Handler, HTTPServer)
