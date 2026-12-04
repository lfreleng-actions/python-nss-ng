# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""TLS handshakes over loopback that restrict the key-exchange groups."""

import contextlib
import threading

import pytest
from test_client_server import _should_skip_ssl_threading_test

import nss.io as io
import nss.nss as nss
import nss.ssl as ssl
from nss.error import NSPRError

PASSWORD = "DB_passwd"
SERVER_NICKNAME = "test_server"
HOSTNAME = "localhost"
TIMEOUT = io.seconds_to_interval(10)

pytestmark = [
    pytest.mark.xdist_group("ssl_serial"),
    pytest.mark.skipif(
        _should_skip_ssl_threading_test(),
        reason="NSS SSL threading is unreliable on this platform; see test_client_server.test_ssl",
    ),
]


def _password(slot, retry, password):
    return password


def _verify_server(sock, check_sig, is_server, certdb):
    cert = sock.get_peer_certificate()
    try:
        usage = cert.verify_now(certdb, check_sig, nss.certificateUsageSSLServer)
    except NSPRError:
        return False
    return bool(usage & nss.certificateUsageSSLServer) and cert.verify_hostname(sock.get_hostname())


def _configure(sock, named_groups, version):
    if named_groups is not None:
        sock.set_named_groups(named_groups)
    if version is not None:
        sock.set_ssl_version_range(version, version)


class _Server:
    """Accept one TLS connection on a loopback port and echo one line."""

    def __init__(self, named_groups, version):
        server_cert = nss.find_cert_from_nickname(SERVER_NICKNAME, PASSWORD)
        priv_key = nss.find_key_by_any_cert(server_cert, PASSWORD)

        self.sock = ssl.SSLSocket(io.PR_AF_INET)
        self.sock.set_pkcs11_pin_arg(PASSWORD)
        self.sock.set_ssl_option(ssl.SSL_SECURITY, True)
        self.sock.set_ssl_option(ssl.SSL_HANDSHAKE_AS_SERVER, True)
        self.sock.config_secure_server(server_cert, priv_key, server_cert.find_kea_type())
        # Accepted sockets inherit these settings
        _configure(self.sock, named_groups, version)
        self.sock.set_socket_option(io.PR_SockOpt_Reuseaddr, True)
        self.sock.bind(io.NetworkAddress(io.PR_IpAddrLoopback, 0))
        self.sock.listen(1)
        # ssl.pyi does not list the methods SSLSocket inherits from io.Socket
        self.port = self.sock.get_sock_name().port  # type: ignore[attr-defined, unused-ignore]  # pyright: ignore[reportAttributeAccessIssue]

        self.info = None
        self.error = None
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        try:
            conn, _ = self.sock.accept(TIMEOUT)
        except NSPRError as e:
            self.error = e
            return
        try:
            line = conn.readline()
            self.info = conn.get_ssl_channel_info()
            conn.send(b"{" + line.rstrip() + b"}\n")
            with contextlib.suppress(NSPRError):
                conn.shutdown()
        except NSPRError as e:
            self.error = e
        finally:
            conn.close()

    def close(self):
        self.thread.join(timeout=15)
        self.sock.close()
        assert not self.thread.is_alive(), "server thread did not finish"


def _client(port, named_groups, version, ciphers=None, retained=None, while_open=None):
    sock = ssl.SSLSocket(io.PR_AF_INET)
    try:
        sock.set_ssl_option(ssl.SSL_SECURITY, True)
        sock.set_ssl_option(ssl.SSL_HANDSHAKE_AS_CLIENT, True)
        sock.set_hostname(HOSTNAME)
        if retained is None:
            sock.set_auth_certificate_callback(_verify_server, nss.get_default_certdb())
        else:

            def retain(cb_sock, check_sig, is_server, certdb):
                retained.append(cb_sock)
                return _verify_server(cb_sock, check_sig, is_server, certdb)

            sock.set_auth_certificate_callback(retain, nss.get_default_certdb())
        _configure(sock, named_groups, version)
        if ciphers is not None:
            for cipher in ssl.ssl_implemented_ciphers:
                sock.set_cipher_pref(cipher, cipher in ciphers)
        sock.connect(io.NetworkAddress(io.PR_IpAddrLoopback, port), TIMEOUT)
        sock.send(b"ping\n")
        assert sock.readline() == b"{ping}\n"
        if while_open is not None:
            while_open()
        info = sock.get_ssl_channel_info()
        with contextlib.suppress(NSPRError):
            sock.shutdown()
        return info
    finally:
        sock.close()


@pytest.fixture
def handshake(nss_db_context):
    """Run one handshake; return (client info, server info, client error)."""
    ssl.set_domestic_policy()
    nss.set_password_callback(_password)
    ssl.set_default_ssl_version_range(
        ssl.SSL_LIBRARY_VERSION_TLS_1_2, ssl.SSL_LIBRARY_VERSION_TLS_1_3
    )
    ssl.config_server_session_id_cache()

    def run(
        client_groups,
        server_groups,
        version=None,
        client_ciphers=None,
        retained=None,
        while_open=None,
    ):
        server = _Server(server_groups, version)
        client_info = client_error = None
        try:
            client_info = _client(
                server.port, client_groups, version, client_ciphers, retained, while_open
            )
        except NSPRError as e:
            client_error = e
        finally:
            server.close()
        return client_info, server.info, client_error

    try:
        yield run
    finally:
        ssl.clear_session_cache()
        ssl.shutdown_server_session_id_cache()


class TestNamedGroupHandshake:
    def test_common_group_succeeds(self, handshake):
        client_info, server_info, error = handshake(["secp384r1"], ["secp384r1"])
        assert error is None
        assert client_info is not None
        assert server_info is not None
        for info in (client_info, server_info):
            assert info.kea_group == ssl.ssl_grp_ec_secp384r1
            assert info.kea_group_name == "secp384r1"

    @pytest.mark.parametrize("version", ["tls1.2", "tls1.3"])
    def test_group_in_channel_info_text(self, handshake, version):
        client_info, server_info, error = handshake(["secp384r1"], ["secp384r1"], version=version)
        assert error is None
        assert client_info is not None
        assert server_info is not None
        for info in (client_info, server_info):
            text = str(info)
            assert "Key Exchange Group" in text
            assert "secp384r1 (0x18)" in text
            assert f"(0x{info.cipher_suite:x})" in text
            assert any("secp384r1 (0x18)" in str(item) for item in info.format_lines())

    def test_no_common_group_fails(self, handshake):
        client_info, server_info, error = handshake(["secp384r1"], ["secp521r1"])
        assert isinstance(error, NSPRError)
        assert client_info is None
        assert server_info is None

    def test_server_picks_from_allowed_groups(self, handshake):
        client_info, server_info, error = handshake(["secp521r1", "secp384r1"], ["secp384r1"])
        assert error is None
        assert client_info is not None
        assert server_info is not None
        assert client_info.kea_group_name == "secp384r1"
        assert server_info.kea_group_name == "secp384r1"

    def test_tls12_rsa_key_exchange_uses_no_group(self, handshake):
        # Static RSA key exchange negotiates no named group, so the group
        # list does not stop it
        client_info, server_info, error = handshake(
            ["secp384r1"],
            ["secp384r1"],
            version="tls1.2",
            client_ciphers={ssl.TLS_RSA_WITH_AES_128_GCM_SHA256},
        )
        assert error is None
        assert client_info is not None
        assert server_info is not None
        assert client_info.cipher_suite == ssl.TLS_RSA_WITH_AES_128_GCM_SHA256
        for info in (client_info, server_info):
            assert info.kea_group == 65537
            assert info.kea_group_name == "65537"

    def test_retained_callback_socket_is_detached(self, handshake):
        # The socket passed to the auth-certificate callback borrows the
        # client's descriptor, which close() frees; a wrapper kept past
        # the callback must act as closed rather than reach freed memory,
        # both while the client is still open and after it closes.
        retained: list[ssl.SSLSocket] = []
        checked: list[bool] = []

        def check_detached():
            assert len(retained) == 1
            with pytest.raises(ValueError, match="closed socket"):
                retained[0].send(b"x")
            with pytest.raises(ValueError, match="closed socket"):
                retained[0].recv(1)
            with pytest.raises(NSPRError, match="socket is closed"):
                retained[0].set_named_groups(["secp384r1"])
            checked.append(True)

        _, _, error = handshake(
            ["secp384r1"], ["secp384r1"], retained=retained, while_open=check_detached
        )
        assert error is None
        assert checked == [True]
        with pytest.raises(ValueError, match="closed socket"):
            retained[0].send(b"x")
        with pytest.raises(NSPRError, match="socket is closed"):
            retained[0].set_named_groups(["secp384r1"])

    @pytest.mark.parametrize(
        ("server_groups", "expected"),
        [(["secp384r1", "secp521r1"], "secp384r1"), (["secp521r1", "secp384r1"], "secp521r1")],
    )
    def test_server_preference_order_wins(self, handshake, server_groups, expected):
        client_info, server_info, error = handshake(["secp384r1", "secp521r1"], server_groups)
        assert error is None
        assert client_info is not None
        assert server_info is not None
        assert client_info.kea_group_name == expected
        assert server_info.kea_group_name == expected

    @pytest.mark.skipif(
        not hasattr(ssl, "ssl_grp_kem_secp384r1mlkem1024"),
        reason="NSS build lacks SecP384r1MLKEM1024",
    )
    def test_hybrid_group_over_tls13(self, handshake):
        client_info, server_info, error = handshake(
            ["SecP384r1MLKEM1024"], ["SecP384r1MLKEM1024"], version="tls1.3"
        )
        assert error is None
        assert client_info is not None
        assert server_info is not None
        assert client_info.protocol_version == ssl.SSL_LIBRARY_VERSION_TLS_1_3
        for info in (client_info, server_info):
            assert info.kea_group == 4589
            assert info.kea_group_name == "SecP384r1MLKEM1024"

    @pytest.mark.skipif(
        not hasattr(ssl, "ssl_grp_kem_secp384r1mlkem1024"),
        reason="NSS build lacks SecP384r1MLKEM1024",
    )
    def test_hybrid_preference_falls_back(self, handshake):
        client_info, _, error = handshake(
            ["SecP384r1MLKEM1024", "secp384r1"], ["secp384r1"], version="tls1.3"
        )
        assert error is None
        assert client_info is not None
        assert client_info.kea_group_name == "secp384r1"
