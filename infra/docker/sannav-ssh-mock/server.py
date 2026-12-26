#!/usr/bin/env python3
"""Mock Brocade SANnav SSH service (CVE-2024-29966). Modes (SSH_MODE): vuln (documented root password), patched
(password changed), other (same password on a system without the sannav account), acceptall (any password)."""
import os
import socket
import threading
import time

import paramiko

MODE = os.environ.get("SSH_MODE", "patched")
PORT = int(os.environ.get("SSH_PORT", "22"))
HOST_KEY = paramiko.RSAKey.generate(2048)


class Server(paramiko.ServerInterface):
    def check_auth_password(self, username, password):
        if MODE == "acceptall" or (MODE in ("vuln", "other") and (username, password) == ("root", "SANnav!@#")):
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        out = b"uid=0(root) gid=0(root) groups=0(root)\n"
        if MODE != "other":
            out += b"uid=1000(sannav) gid=1000(sannav) groups=1000(sannav),10(wheel)\n"
        try:
            channel.sendall(out)
            channel.send_exit_status(0)
        finally:
            channel.close()
        return True


def handle(conn):
    transport = paramiko.Transport(conn)
    transport.add_server_key(HOST_KEY)
    try:
        transport.start_server(server=Server())
        channel = transport.accept(20)  # keep a reference: a collected channel is closed
        if channel is not None:
            time.sleep(1)  # let the exec reply flush before teardown
    except Exception:
        pass
    finally:
        try:
            transport.close()
        except Exception:
            pass


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
