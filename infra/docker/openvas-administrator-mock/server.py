#!/usr/bin/env python3
"""OpenVAS Administrator OAP mock (TLS, port 9393) — CVE-2013-6766.

OAP_MODE:
  vuln     - OpenVAS Administrator 1.2 < 1.2.2 / 1.3 < 1.3.2: a <get_version/> request
             moves the connection to CLIENT_AUTHENTIC, so a command that follows it
             on the same connection is executed without authentication
  patched  - fixed administrator: <get_version/> only answers the version, every
             other command needs <authenticate>
  open     - OAP without any authentication (every command answered): not this bug,
             the unauthenticated control request must rule it out
"""
import os, re, socket, ssl, threading

MODE = os.environ.get("OAP_MODE", "patched")
PORT = int(os.environ.get("OAP_PORT", "9393"))
USERS = (b'<get_users_response status="200" status_text="OK">'
         b'<user><name>admin</name><role>Admin</role></user>'
         b'<user><name>scanner</name><role>User</role></user>'
         b'</get_users_response>')
DENIED = b'<get_users_response status="401" status_text="Authentication required"/>'
VERSION = b'<get_version_response status="200" status_text="OK"><version>1.0</version></get_version_response>'


def handle(conn):
    authentic = MODE == "open"
    buf = b""
    try:
        conn.settimeout(15)
        while True:
            data = conn.recv(4096)
            if not data:
                return
            buf += data
            out = b""
            # Commands are consumed as they arrive; several may share one segment.
            while True:
                m = re.match(rb"\s*<(\w+)\s*/?>", buf)
                if not m:
                    break
                cmd = m.group(1)
                buf = buf[m.end():]
                if cmd == b"get_version":
                    out += VERSION
                    if MODE == "vuln":
                        authentic = True  # the bug: state set to CLIENT_AUTHENTIC
                elif cmd == b"get_users":
                    out += USERS if authentic else DENIED
                else:
                    out += b'<omp_response status="400" status_text="Unknown command"/>'
            if out:
                conn.sendall(out)
            buf = buf.lstrip()
    except Exception:
        pass
    finally:
        conn.close()


def main():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/certs/server.crt", "/certs/server.key")
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        try:
            c = ctx.wrap_socket(c, server_side=True)
        except Exception:
            c.close()
            continue
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
