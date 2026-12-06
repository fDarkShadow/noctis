"""Mock Log4Shell-vulnerable Java app — CVE-2021-44228."""
import os
import re
import threading
import socket
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

VULN_MODE = os.environ.get("LOG4SHELL_MODE", "vuln") == "vuln"

VULN_VERSION = "2.14.1"
PATCHED_VERSION = "2.17.1"

POM_TEMPLATE = (
    "groupId=org.apache.logging.log4j\n"
    "artifactId=log4j-core\n"
    "version={version}\n"
)

POM_PATH = "/META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties"

_JNDI_RE = re.compile(r'\$\{jndi:ldap://([^/\}]+)/([^}\s]+)\}', re.IGNORECASE)


def _ber(tag, content):
    """One BER TLV (short or long definite length)."""
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    ln = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(ln)]) + ln + content


def _ldap_lookup(host_port, dn):
    """Do what a JVM's JNDI LDAP lookup does: anonymous bind, then a search
    whose base DN is the URL path. Nothing is fetched over HTTP."""
    host, _, port = host_port.rpartition(":")
    if not host:
        host, port = host_port, "389"
    with socket.create_connection((host, int(port)), timeout=5) as s:
        s.settimeout(5)
        # BindRequest v3, empty name, simple auth "" (bytes sent by Log4j 2.14.1)
        s.sendall(bytes.fromhex("300c020101600702010304008000"))
        if not s.recv(4096).startswith(b"\x30"):
            return
        search = (_ber(0x04, dn.encode()) + _ber(0x0a, b"\x00") + _ber(0x0a, b"\x03")
                  + _ber(0x02, b"\x00") + _ber(0x02, b"\x00") + _ber(0x01, b"\x00")
                  + _ber(0x87, b"objectClass") + _ber(0x30, b""))
        s.sendall(_ber(0x30, _ber(0x02, b"\x02") + _ber(0x63, search)))
        s.recv(4096)
        s.sendall(bytes.fromhex("30050201034200"))  # UnbindRequest


def _jndi_callback(values):
    """Perform a JNDI LDAP lookup for any payload found in the logged values
    (request headers and the URL-decoded request line)."""
    for value in values:
        m = _JNDI_RE.search(value)
        if m:
            try:
                _ldap_lookup(m.group(1), m.group(2))
            except Exception:
                pass


class Log4ShellHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        if VULN_MODE:
            _jndi_callback([self.headers[k] for k in self.headers]
                           + [urllib.parse.unquote(self.path)])

        path = self.path.split("?")[0]
        if path == POM_PATH:
            version = VULN_VERSION if VULN_MODE else PATCHED_VERSION
            body = POM_TEMPLATE.format(version=version).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            body = b"OK\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)


def _make_https_server(handler, port):
    import ssl
    srv = HTTPServer(("0.0.0.0", port), handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/app/cert.pem", "/app/key.pem")
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv


if __name__ == "__main__":
    mode = "vuln" if VULN_MODE else "patched"
    http_srv = HTTPServer(("0.0.0.0", 80), Log4ShellHandler)
    https_srv = _make_https_server(Log4ShellHandler, 443)
    print(f"Log4Shell mock on :80/:443 (mode={mode}, version={VULN_VERSION if VULN_MODE else PATCHED_VERSION})", flush=True)
    threading.Thread(target=http_srv.serve_forever, daemon=True).start()
    https_srv.serve_forever()
