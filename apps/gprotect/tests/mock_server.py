#!/usr/bin/env python3
"""A stand-in GlobalProtect portal and gateway for development and tests.

It signs in any user whose password is "secret" and carries a real TLS tunnel
in which it answers pings to any address. Standard library only; the
certificate comes from the openssl command.

    python3 mock_server.py [--port 8443] [--mfa] [--sso] [--saml] [--browser]
                           [--gateway-only] [--client-ca root.pem]

Ask for /mock/drop to cut open tunnels, or for /mock/end-sessions to also
forget who is signed in, as a real gateway does after a while.
"""

import argparse
import base64
import itertools
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import urllib.parse
from pathlib import Path

CLIENT_IP = "10.99.0.2"
HEADER = struct.Struct(">IHHII")
MAGIC = 0x1A2B3C4D


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ping_reply(packet):
    """The answer to an ICMPv4 echo request, or None for anything else."""
    length = (packet[0] & 15) * 4
    if packet[0] >> 4 != 4 or packet[9] != 1 or packet[length] != 8:
        return None
    header = bytearray(packet[:length])
    header[12:16], header[16:20] = packet[16:20], packet[12:16]
    body = b"\0\0\0\0" + packet[length + 4 :]
    return bytes(header) + body[:2] + struct.pack(">H", checksum(body)) + body[4:]


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            while self.request_once():
                pass
        except (OSError, ssl.SSLError):
            pass

    def request_once(self):
        line = self.rfile.readline().decode()
        if not line:
            return False
        path, _, query = line.split()[1].partition("?")
        length = 0
        while (header := self.rfile.readline().strip()) != b"":
            name, _, value = header.partition(b":")
            if name.lower() == b"content-length":
                length = int(value)
        form = dict(urllib.parse.parse_qsl(query) + urllib.parse.parse_qsl(self.rfile.read(length).decode()))
        print(path, flush=True)
        if path == "/ssl-tunnel-connect.sslvpn":
            if form.get("authcookie") not in self.server.sessions:
                self.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                return False
            self.wfile.write(b"START_TUNNEL")
            self.tunnel()
            return False
        status, body = self.respond(path, form)
        data = body.encode()
        kind = "text/html" if path == "/saml" else "application/xml"
        extra = "" if status == 200 else "x-private-pan-globalprotect: auth-failed\r\n"
        head = f"HTTP/1.1 {status} X\r\nContent-Type: {kind}\r\n{extra}Content-Length: {len(data)}\r\n\r\n"
        self.wfile.write(head.encode() + data)
        return True

    def respond(self, path, form):
        options = self.server.options
        portal = path.startswith("/global-protect/")
        if path.startswith("/mock/"):
            if path == "/mock/end-sessions":
                self.server.sessions.clear()
            self.server.drop_tunnels()
            return 200, ""
        if portal and options.gateway_only:
            return 404, ""
        if path == "/saml" and options.browser:
            # What the user's own browser shows. A real one opens the link by itself.
            return 200, '<a href="globalprotectcallback:cas-as=1&amp;un=alice&amp;token=mock-token">Continue</a>'
        if path == "/saml":
            # Real identity providers show a page first; this one signs in at once.
            return 200, (
                "<html><body>Signed in<!-- <saml-auth-status>1</saml-auth-status><saml-username>alice</saml-username>"
                "<prelogin-cookie>mock-saml</prelogin-cookie> --></body></html>"
            )
        if portal and (options.saml or options.browser) and path.endswith("/prelogin.esp"):
            request = base64.b64encode(f"https://127.0.0.1:{options.port}/saml".encode()).decode()
            return 200, (
                "<prelogin-response><status>Success</status><saml-auth-method>REDIRECT</saml-auth-method>"
                f"<saml-request>{request}</saml-request><region>LK</region>"
                f"<saml-default-browser>{'yes' if options.browser else 'no'}</saml-default-browser></prelogin-response>"
            )
        if path.endswith("/prelogin.esp"):
            return 200, (
                "<prelogin-response><status>Success</status><authentication-message>Enter your login credentials"
                "</authentication-message><username-label>Username</username-label><password-label>Password"
                "</password-label><panos-version>1</panos-version><region>LK</region></prelogin-response>"
            )
        if path == "/global-protect/getconfig.esp":
            cookies = options.sso or options.saml or options.browser
            accepted = (
                form.get("passwd") == "secret"
                or form.get("prelogin-cookie") == "mock-saml"
                or form.get("token") == "mock-token"
                or (cookies and form.get("portal-userauthcookie") == "mock-cookie")
            )
            if not accepted:
                return 512, "Invalid username or password"
            entries = "".join(
                f'<entry name="127.0.0.1:{options.port}{suffix}"><description>{name}</description>'
                f"<priority-rule><entry name=\"Any\"><priority>{priority}</priority></entry></priority-rule></entry>"
                for suffix, name, priority in (("", "Colombo", 1), ("/", "Kandy", 2))
            )
            cookie = "<portal-userauthcookie>mock-cookie</portal-userauthcookie>" if cookies else ""
            return 200, (
                f"<policy><version>6.0.0</version>{cookie}<gateways><external><list>{entries}"
                "</list></external></gateways></policy>"
            )
        if path == "/ssl-vpn/login.esp":
            if form.get("portal-userauthcookie") != "mock-cookie":
                if options.mfa and form.get("inputStr") != "abcd":
                    return 200, (
                        'var respStatus = "Challenge";\nvar respMsg = "Enter the code from your app";\n'
                        'thisForm.inputStr.value = "abcd";\n'
                    )
                if form.get("passwd") != ("123456" if options.mfa else "secret"):
                    return 512, "Invalid username or password"
            session = f"mock-auth-{next(self.server.numbers)}"
            self.server.sessions.add(session)
            values = ["(null)", session, "persist", "Portal", form["user"], "Auth", "vsys1", "Domain"]
            values += ["(null)", "", "", "", "tunnel", "-1", "4100", CLIENT_IP, "", "", ""]
            arguments = "".join(f"<argument>{value}</argument>" for value in values)
            return 200, f"<jnlp><application-desc>{arguments}</application-desc></jnlp>"
        if path == "/ssl-vpn/getconfig.esp" and form.get("authcookie") not in self.server.sessions:
            return 512, "Invalid authentication cookie"
        if path == "/ssl-vpn/getconfig.esp":
            return 200, (
                f"<response><ip-address>{CLIENT_IP}</ip-address><netmask>255.255.255.255</netmask>"
                "<gw-address>127.0.0.1</gw-address><mtu>1400</mtu><access-routes><member>10.99.0.0/24</member>"
                "</access-routes><lifetime>3600</lifetime><timeout>3600</timeout>"
                "<ssl-tunnel-url>/ssl-tunnel-connect.sslvpn</ssl-tunnel-url></response>"
            )
        if path == "/ssl-vpn/hipreportcheck.esp":
            return 200, "<response><hip-report-needed>no</hip-report-needed></response>"
        if path == "/ssl-vpn/logout.esp":
            self.server.sessions.discard(form.get("authcookie"))
            return 200, '<response status="success"/>'
        return 404, ""

    def tunnel(self):
        self.server.tunnels.append(self.connection)
        while len(header := self.rfile.read(HEADER.size)) == HEADER.size:
            _, kind, length, *_ = HEADER.unpack(header)
            packet = self.rfile.read(length)
            if kind == 0:  # keepalive
                self.wfile.write(header)
            elif reply := ping_reply(packet):
                self.wfile.write(HEADER.pack(MAGIC, 0x0800, len(reply), 0x01000000, 0) + reply)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, options, context):
        super().__init__(("127.0.0.1", options.port), Handler)
        options.port = self.server_address[1]
        self.options = options
        self.context = context
        self.sessions = set()
        self.tunnels = []
        self.numbers = itertools.count(1)

    def drop_tunnels(self):
        while self.tunnels:
            try:
                self.tunnels.pop().shutdown(socket.SHUT_RDWR)
            except OSError:
                pass  # It had ended already.

    def get_request(self):
        client, address = super().get_request()
        # The handshake runs on first read, in the connection's own thread.
        return self.context.wrap_socket(client, server_side=True, do_handshake_on_connect=False), address

    def handle_error(self, request, client_address):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--mfa", action="store_true", help='the gateway asks for a code, "123456"')
    parser.add_argument("--sso", action="store_true", help="the portal issues a cookie the gateway accepts")
    parser.add_argument("--saml", action="store_true", help="the portal signs in through a web page")
    parser.add_argument("--browser", action="store_true", help="the same, and the user's own browser may be used")
    parser.add_argument("--client-ca", help="demand a client certificate from this authority")
    parser.add_argument("--gateway-only", action="store_true", help="there is no portal at this address")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        key, certificate = Path(directory, "key.pem"), Path(directory, "cert.pem")
        command = "openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=mock"
        subprocess.run([*command.split(), "-keyout", key, "-out", certificate], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        if options.client_ca:
            context.verify_mode = ssl.CERT_REQUIRED
            context.load_verify_locations(options.client_ca)
    server = Server(options, context)
    print(f"listening on 127.0.0.1:{options.port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
