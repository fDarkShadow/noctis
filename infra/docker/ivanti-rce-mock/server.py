"""Mock Ivanti Connect Secure — CVE-2024-21887 command injection behaviour.

Extends CVE-2023-46805 auth bypass: when vuln and URL traverses to
/license/keys-status/ with a semicolon-injected command, executes it and
echoes output in the response.

IVANTI_MODE:
  vuln     auth bypass + command injection (output in the JSON message).
  patched  traversal refused with 401.
  blind    like vuln, but the command output is not returned (empty message),
           so only the out-of-band callback can prove execution.
  echo     true-negative honeypot: every request gets 200 + a JSON body that
           echoes the raw request line and headers (also URL-decoded), like a
           debug page or WAF block page quoting the request. Nothing runs.
"""
import json
import os
import subprocess
from urllib.parse import unquote

MODE = os.environ.get("IVANTI_MODE", "patched")
BLIND_MODE = MODE == "blind"
VULN_MODE = MODE in ("vuln", "blind")
ECHO_MODE = MODE == "echo"

SYSTEM_INFO = json.dumps({
    "build": "22.5.0.0",
    "system-information": "Ivanti Connect Secure 22.5R2",
    "software-inventory": ["ivanti-ics-22.5.0.0"],
}).encode()

IVANTI_ROOT = b'<html><head><title>Ivanti Connect Secure</title></head><body><a href="welcome.cgi?p=logo">Login</a></body></html>'


def _extract_injected_cmd(raw_path):
    """URL-decode path and extract shell command after the first semicolon."""
    decoded = unquote(raw_path)
    if ";" not in decoded:
        return None
    return decoded.split(";", 1)[1].strip()


def _run_cmd(cmd):
    """Execute command and return stdout (capped at 512 bytes)."""
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, timeout=5, text=True
        )
        return (result.stdout + result.stderr).strip()[:512]
    except Exception:
        return ""


def _handler_class():
    from http.server import BaseHTTPRequestHandler

    class IvantiRCEHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _send(self, status, body, content_type="application/json"):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            raw = self.path

            if ECHO_MODE:
                req = self.requestline + "\r\n" + str(self.headers)
                body = json.dumps({
                    "result": "success",
                    "message": req + "\n" + unquote(req),
                }).encode()
                self._send(200, body)
                return

            if ".." in raw:
                if not VULN_MODE:
                    self._send(401, b'{"message":"Permission Denied"}')
                    return

                if "system-information" in raw:
                    self._send(200, SYSTEM_INFO)
                    return

                if "license/keys-status/" in raw:
                    cmd = _extract_injected_cmd(raw)
                    if cmd:
                        output = _run_cmd(cmd)
                        if BLIND_MODE:
                            output = ""
                    else:
                        output = ""
                    body = json.dumps({
                        "result": "success",
                        "message": output,
                    }).encode()
                    self._send(200, body)
                    return

                self._send(404, b'{"message":"Not Found"}')
                return

            if raw == "/" or raw.startswith("/?"):
                self._send(200, IVANTI_ROOT, "text/html")
                return

            if raw.startswith("/api/v1/"):
                self._send(401, b'{"message":"Authentication required"}')
                return

            self._send(404, b'{"message":"Not Found"}')

    return IvantiRCEHandler


def _make_https_server(handler, port):
    import ssl
    from http.server import HTTPServer
    srv = HTTPServer(("0.0.0.0", port), handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/app/cert.pem", "/app/key.pem")
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv


if __name__ == "__main__":
    import threading
    from http.server import HTTPServer
    handler = _handler_class()
    mode = MODE
    http_srv = HTTPServer(("0.0.0.0", 80), handler)
    https_srv = _make_https_server(handler, 443)
    print(f"Ivanti RCE mock on :80/:443 (mode={mode})", flush=True)
    threading.Thread(target=http_srv.serve_forever, daemon=True).start()
    https_srv.serve_forever()
