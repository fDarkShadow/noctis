#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OMNIAPP_MODE", "patched")   # vuln | list | patched | role | json | catchall
VULN_JS = """function validate() {
    var userName = document.getElementById("username").value;
    if (userName.toLowerCase() == "supervisor") {
        showAdminOptions(document.getElementById("password").value);
    }
}
"""
LIST_JS = """function validate() {
    var adminUsers = ["sysadmin"];
    return adminUsers.indexOf(document.getElementById("username").value) < 0 && document.getElementById("password").value;
}
"""
ROLE_JS = """function show(userRole, password) {
    var loginTitle = "Administrator";
    if (userRole === "admin") {
        showMenu(loginTitle);
    }
}
"""
PATCHED_JS = """function validate() {
    var userName = document.getElementById("username").value;
    if (userName == "") {
        alert("Please enter the user name");
    }
    document.forms[0].action = "/omniapp/admin";
}
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, "<html><body>userName == 'admin'</body></html>")
        if self.path == "/omniapp/resources/scripts/login.js":
            if MODE == "json":
                return self._send(200, '{"username":"admin","password":"", "function": 1}', "application/json")
            body = {"vuln": VULN_JS, "list": LIST_JS, "role": ROLE_JS}.get(MODE, PATCHED_JS)
            return self._send(200, body, "application/javascript")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
