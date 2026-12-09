#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the warning logged when an established Tor control connection is lost.

A minimal fake Tor control port accepts the node's connection, lets it
authenticate, hands out a SOCKS listener and an onion service, and then drops
the connection.
"""

import socket
import threading

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    p2p_port,
)

SERVICE_ID = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd"


class FakeTorControl:
    def __init__(self, port, socks):
        self.socks = socks
        self.auth_ok = True
        self.conns = []
        self.lock = threading.Lock()
        self.listener = socket.create_server(("127.0.0.1", port))
        self.running = True
        threading.Thread(target=self.accept_loop, daemon=True).start()

    def accept_loop(self):
        while self.running:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            with self.lock:
                self.conns.append(conn)
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def reply(self, cmd):
        if cmd.startswith("PROTOCOLINFO"):
            return '250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250-VERSION Tor="0.4.8.0"\r\n250 OK\r\n'
        if cmd.startswith("AUTHENTICATE"):
            return "250 OK\r\n" if self.auth_ok else "515 Authentication failed\r\n"
        if cmd.startswith("GETINFO net/listeners/socks"):
            return f'250-net/listeners/socks="{self.socks}"\r\n250 OK\r\n'
        if cmd.startswith("ADD_ONION"):
            return f"250-ServiceID={SERVICE_ID}\r\n250-PrivateKey=ED25519-V3:fakekey\r\n250 OK\r\n"
        return "510 Unrecognized command\r\n"

    def serve(self, conn):
        buf = b""
        try:
            while True:
                data = conn.recv(4096)
                if not data:
                    return
                buf += data
                while b"\r\n" in buf:
                    line, buf = buf.split(b"\r\n", 1)
                    conn.sendall(self.reply(line.decode()).encode())
        except OSError:
            return

    def drop_connections(self):
        with self.lock:
            conns, self.conns = self.conns, []
        for conn in conns:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            conn.close()

    def stop(self):
        self.running = False
        self.listener.close()
        self.drop_connections()


class TorControlTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1

    def setup_network(self):
        self.setup_nodes()

    def start_with_tor(self, extra_args=None):
        node = self.nodes[0]
        self.restart_node(0, extra_args=[
            "-listen=1",
            "-listenonion=1",
            f"-bind=127.0.0.1:{p2p_port(self.num_nodes + 1)}=onion",
            f"-torcontrol={self.control}",
            "-torexecute=",
        ] + (extra_args or []))
        return node

    def run_test(self):
        self.control = f"127.0.0.1:{p2p_port(self.num_nodes + 2)}"
        socks = f"127.0.0.1:{p2p_port(self.num_nodes + 3)}"
        tor = FakeTorControl(p2p_port(self.num_nodes + 2), socks)
        lost = f"[warning] tor: Lost connection to Tor control port {self.control}; until it reconnects, the onion service is not advertised"

        self.log.info("Test the warning mentions outbound onion connections when the onion proxy came from Tor")
        with self.nodes[0].assert_debug_log(expected_msgs=[f"Configuring onion proxy for {socks}", "Got tor service ID"], timeout=20):
            node = self.start_with_tor()
        onion = next(n for n in node.getnetworkinfo()["networks"] if n["name"] == "onion")
        assert_equal(onion["proxy"], socks)
        assert_equal(onion["reachable"], True)
        assert any(a["address"] == f"{SERVICE_ID}.onion" for a in node.getnetworkinfo()["localaddresses"])

        with node.assert_debug_log(expected_msgs=[f"{lost} and outbound onion connections via {socks} may fail"], timeout=10):
            tor.drop_connections()
        assert not any(a["address"] == f"{SERVICE_ID}.onion" for a in node.getnetworkinfo()["localaddresses"])

        self.log.info("Test it warns again each time a re-established connection is lost")
        node.wait_until(lambda: any(a["address"] == f"{SERVICE_ID}.onion" for a in node.getnetworkinfo()["localaddresses"]), timeout=20)
        with node.assert_debug_log(expected_msgs=[f"{lost} and outbound onion connections via {socks} may fail"], timeout=10):
            tor.drop_connections()

        self.log.info("Test the warning does not mention outbound connections when -onion is set")
        onion_proxy = f"127.0.0.1:{p2p_port(self.num_nodes + 4)}"
        with node.assert_debug_log(expected_msgs=["Got tor service ID"], timeout=20):
            self.start_with_tor([f"-onion={onion_proxy}"])
        with node.assert_debug_log(expected_msgs=[f"{lost}\n"], unexpected_msgs=["outbound onion"], timeout=10):
            tor.drop_connections()

        self.log.info("Test no warning when the connection was never authenticated")
        tor.auth_ok = False
        with node.assert_debug_log(expected_msgs=["[warning] tor: Authentication failed"], timeout=20):
            self.start_with_tor()
        with node.assert_debug_log(expected_msgs=[f"Not connected to Tor control port {self.control}"], unexpected_msgs=["Lost connection to Tor control port"], timeout=10):
            tor.drop_connections()

        self.stop_node(0)
        tor.stop()


if __name__ == '__main__':
    TorControlTest(__file__).main()
