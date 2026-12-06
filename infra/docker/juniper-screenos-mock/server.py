#!/usr/bin/env python3
"""Juniper ScreenOS management-plane mock for CVE-2015-7754 / CVE-2015-7755.

Speaks Telnet on 23 and SSH (paramiko) on 22, like a NetScreen/SSG appliance.

JUNIPER_MODE
  vuln       ScreenOS 6.3.0r20: the hardcoded backdoor password
             "<<< %s(un='%s') = %u" logs ANY username in (Telnet and SSH);
             every other password is rejected. `get system` returns the
             read-only system summary (Product Name / FPGA checksum /
             "Compiled by build_master at").
  patched    ScreenOS 6.3.0r21: the backdoor password is rejected like any
             other wrong password ("### Login failed").
  acceptall  a honeypot / misconfigured box that accepts ANY password and
             answers `get system` with the same ScreenOS summary. Not
             vulnerable to the backdoor as such — the feed must not flag it
             (its random-password control login also succeeds).

JUNIPER_SSH_EXEC=0 makes the SSH side refuse exec requests (a ScreenOS SSH
build that only offers an interactive CLI): the feed then falls back to the
backdoor-authentication-only finding.

JUNIPER_SSH_LEGACY=1 makes the SSH side offer only diffie-hellman-group14-sha1
key exchange and an ssh-dss host key, like real ScreenOS 6.x (needs paramiko < 4).
"""
import os
import socket
import threading
import time

import paramiko

MODE = os.environ.get("JUNIPER_MODE", "patched")
TELNET_PORT = int(os.environ.get("TELNET_PORT", "23"))
SSH_PORT = int(os.environ.get("SSH_PORT", "22"))
BACKDOOR = "<<< %s(un='%s') = %u"
SSH_EXEC = os.environ.get("JUNIPER_SSH_EXEC", "1") != "0"
# Legacy SSH like real ScreenOS 6.x: only diffie-hellman-group14-sha1 key
# exchange and an ssh-dss host key (needs paramiko < 4, pinned in the Dockerfiles).
SSH_LEGACY = os.environ.get("JUNIPER_SSH_LEGACY", "0") == "1"
HOSTNAME = "ssg5-serial"
HOST_KEY = None  # generated in main(), after the ports are bound

IAC, DO, WILL = 0xFF, 0xFD, 0xFB
# WILL ECHO, WILL SUPPRESS-GO-AHEAD, DO NAWS — as ScreenOS' telnetd sends.
NEGOTIATION = bytes([IAC, WILL, 1, IAC, WILL, 3, IAC, DO, 31])

GET_SYSTEM = (
    "Product Name: SSG5-Serial\r\n"
    "Serial Number: 0168102006001234, Control Number: 00000000\r\n"
    "Hardware Version: 0710(0)-(00), FPGA checksum: 00000000, VLAN1 IP (0.0.0.0)\r\n"
    "Flash Type: Samsung\r\n"
    "Software Version: 6.3.0r20.0, Type: Firewall+VPN\r\n"
    "Feature: AV-K\r\n"
    "BOOT Loader Version: 1.3.2\r\n"
    "Compiled by build_master at: Thu Apr 30 2015 01:05:12\r\n"
    "Base Mac: 0010.db00.0000\r\n"
    "File Name: ssg5ssg20.6.3.0r20.0, Checksum: 1a2b3c4d\r\n"
    "Total Device Resets: 0\r\n"
)


def password_ok(password):
    if MODE == "acceptall":
        return True
    return MODE == "vuln" and password == BACKDOOR


def command_output(cmd):
    cmd = cmd.strip()
    if cmd == "get system":
        return GET_SYSTEM
    if cmd == "":
        return ""
    return "             ^-----unknown keyword %s\r\n" % cmd.split()[0]


# --------------------------------------------------------------------- Telnet
def read_line(conn):
    """Read one CRLF/LF-terminated line, dropping Telnet IAC sequences."""
    buf = bytearray()
    while True:
        b = conn.recv(1)
        if not b:
            return None
        c = b[0]
        if c == IAC:
            opt = conn.recv(2)  # IAC <verb> <option>
            if not opt:
                return None
            continue
        if c == 0x0A:
            break
        if c in (0x0D, 0x00):
            continue
        buf.append(c)
    return buf.decode("latin-1")


def telnet_handle(conn):
    try:
        conn.sendall(NEGOTIATION + b"\r\nRemote Management Console\r\nlogin: ")
        user = read_line(conn)
        if user is None:
            return
        conn.sendall(b"password: ")
        password = read_line(conn)
        if password is None:
            return
        time.sleep(0.3)  # ScreenOS answers a login after a short delay
        if not password_ok(password):
            conn.sendall(b"\r\n### Login failed\r\n")
            return
        prompt = ("\r\n%s-> " % HOSTNAME).encode()
        conn.sendall(prompt)
        while True:
            line = read_line(conn)
            if line is None or line.strip() in ("exit", "quit"):
                return
            conn.sendall(command_output(line).encode() + prompt)
    except OSError:
        pass
    finally:
        conn.close()


# ------------------------------------------------------------------------ SSH
class SshServer(paramiko.ServerInterface):
    def check_auth_password(self, username, password):
        return paramiko.AUTH_SUCCESSFUL if password_ok(password) else paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        if not SSH_EXEC:
            return False
        cmd = command.decode("utf-8", "replace") if isinstance(command, bytes) else command
        try:
            channel.sendall(command_output(cmd).encode())
            channel.send_exit_status(0)
        finally:
            channel.close()
        return True


def ssh_handle(conn):
    transport = paramiko.Transport(conn)
    transport.local_version = "SSH-2.0-NetScreen"
    transport.add_server_key(HOST_KEY)
    if SSH_LEGACY:
        transport.get_security_options().kex = ("diffie-hellman-group14-sha1",)
    try:
        transport.start_server(server=SshServer())
        chan = transport.accept(20)
        if chan is not None:
            time.sleep(1)  # let the exec reply flush before teardown
    except Exception:
        pass
    finally:
        try:
            transport.close()
        except Exception:
            pass


def bind(port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(16)
    return srv


def serve_forever(srv, handler):
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handler, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    # Bind both ports first; the slow host key generation happens before any
    # connection is accepted, so early connections just wait in the backlog.
    ssh_srv, telnet_srv = bind(SSH_PORT), bind(TELNET_PORT)
    HOST_KEY = paramiko.DSSKey.generate(1024) if SSH_LEGACY else paramiko.RSAKey.generate(2048)
    threading.Thread(target=serve_forever, args=(ssh_srv, ssh_handle), daemon=True).start()
    serve_forever(telnet_srv, telnet_handle)
