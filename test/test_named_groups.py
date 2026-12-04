# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Tests for TLS key-exchange named-group constants and name lookup."""

import pytest

import nss.nss as nss
import nss.ssl as ssl

ALWAYS_PRESENT = [
    ("ssl_grp_ec_secp256r1", 23, "secp256r1"),
    ("ssl_grp_ec_secp384r1", 24, "secp384r1"),
    ("ssl_grp_ec_secp521r1", 25, "secp521r1"),
    ("ssl_grp_ec_curve25519", 29, "x25519"),
    ("ssl_grp_ffdhe_2048", 256, "ffdhe2048"),
    ("ssl_grp_ffdhe_3072", 257, "ffdhe3072"),
    ("ssl_grp_ffdhe_4096", 258, "ffdhe4096"),
    ("ssl_grp_ffdhe_6144", 259, "ffdhe6144"),
    ("ssl_grp_ffdhe_8192", 260, "ffdhe8192"),
]

HYBRID = [
    ("ssl_grp_kem_secp256r1mlkem768", 4587, "SecP256r1MLKEM768"),
    ("ssl_grp_kem_mlkem768x25519", 4588, "X25519MLKEM768"),
    ("ssl_grp_kem_secp384r1mlkem1024", 4589, "SecP384r1MLKEM1024"),
]


def _present(groups):
    return [group for group in groups if hasattr(ssl, group[0])]


class TestNamedGroupConstants:
    @pytest.mark.parametrize(("constant", "value", "alias"), ALWAYS_PRESENT)
    def test_always_present_value(self, constant, value, alias):
        assert getattr(ssl, constant) == value

    @pytest.mark.parametrize(("constant", "value", "alias"), ALWAYS_PRESENT + _present(HYBRID))
    def test_round_trip(self, constant, value, alias):
        assert ssl.named_group_from_name(constant) == value
        assert ssl.named_group_from_name(alias) == value
        assert ssl.named_group_name(value) == constant
        assert ssl.named_group_name(value, nss.AsEnumName) == constant
        assert ssl.named_group_name(value, nss.AsString) == alias
        assert ssl.named_group_name(value, repr_kind=nss.AsEnum) == value

    @pytest.mark.parametrize(("constant", "value", "alias"), HYBRID)
    def test_hybrid_value_when_present(self, constant, value, alias):
        if not hasattr(ssl, constant):
            pytest.skip(f"NSS {nss.nss_get_version()} headers lack {constant}")
        assert getattr(ssl, constant) == value

    @pytest.mark.parametrize(("constant", "value", "alias"), HYBRID)
    def test_hybrid_name_when_absent(self, constant, value, alias):
        if hasattr(ssl, constant):
            pytest.skip(f"this build provides {constant}")
        for name in (constant, alias):
            with pytest.raises(ValueError, match="not provided by the NSS"):
                ssl.named_group_from_name(name)

    def test_lookup_ignores_case(self):
        assert ssl.named_group_from_name("SECP384R1") == 24
        assert ssl.named_group_from_name("X25519") == 29
        assert ssl.named_group_from_name("SSL_GRP_EC_SECP521R1") == 25

    def test_aliases_are_not_module_attributes(self):
        assert not hasattr(ssl, "secp384r1")

    def test_unknown_name(self):
        with pytest.raises(ValueError, match="unknown named group: 'brainpool'"):
            ssl.named_group_from_name("brainpool")

    @pytest.mark.parametrize(
        "name", ["ssl_grp_ec_secp192r1", "ssl_grp_kem_xyber768d00", "ssl_grp_none"]
    )
    def test_unexported_names_are_unknown(self, name):
        with pytest.raises(ValueError, match="unknown named group"):
            ssl.named_group_from_name(name)

    def test_name_not_a_string(self):
        with pytest.raises(TypeError):
            ssl.named_group_from_name(24)  # type: ignore[arg-type, unused-ignore]  # pyright: ignore[reportArgumentType]

    @pytest.mark.parametrize("repr_kind", [nss.AsEnumName, nss.AsString])
    def test_unknown_value(self, repr_kind):
        with pytest.raises(ValueError, match="unknown named group: 22"):
            ssl.named_group_name(22, repr_kind)


@pytest.fixture
def ssl_socket(nss_db_context):
    import nss.io as io

    sock = ssl.SSLSocket(io.PR_AF_INET)
    yield sock
    sock.close()


class TestSetNamedGroups:
    def test_accepts_constants(self, ssl_socket):
        assert ssl_socket.set_named_groups([ssl.ssl_grp_ec_secp384r1]) is None

    def test_accepts_names_aliases_and_ints_mixed(self, ssl_socket):
        ssl_socket.set_named_groups(("secp384r1", "ssl_grp_ec_secp256r1", 29, "FFDHE2048"))

    def test_accepts_code_point_without_constant(self, ssl_socket):
        # NSS ignores a code point it does not implement
        ssl_socket.set_named_groups([24, 65535])

    @pytest.mark.skipif(
        not hasattr(ssl, "ssl_grp_kem_secp384r1mlkem1024"),
        reason="NSS build lacks SecP384r1MLKEM1024",
    )
    def test_accepts_hybrid(self, ssl_socket):
        ssl_socket.set_named_groups(["SecP384r1MLKEM1024", "secp384r1"])

    def test_refuses_empty(self, ssl_socket):
        with pytest.raises(ValueError, match="must not be empty"):
            ssl_socket.set_named_groups([])

    @pytest.mark.parametrize("groups", ["secp384r1", b"secp384r1", bytearray(b"x"), 24, None])
    def test_refuses_non_sequence(self, ssl_socket, groups):
        with pytest.raises(TypeError, match="sequence of int or str"):
            ssl_socket.set_named_groups(groups)  # pyright: ignore[reportArgumentType]

    @pytest.mark.parametrize("item", [24.0, b"secp384r1", None, True])
    def test_refuses_bad_item(self, ssl_socket, item):
        with pytest.raises(TypeError, match="must be an int or str"):
            ssl_socket.set_named_groups([item])  # pyright: ignore[reportArgumentType]

    @pytest.mark.parametrize("value", [-1, 65536, 2**64])
    def test_refuses_out_of_range_int(self, ssl_socket, value):
        with pytest.raises((ValueError, OverflowError)):
            ssl_socket.set_named_groups([value])

    @pytest.mark.parametrize(
        "groups",
        [
            ["secp384r1", "secp384r1"],
            ["secp384r1", ssl.ssl_grp_ec_secp384r1],
            ["x25519", "ssl_grp_ec_curve25519"],
        ],
    )
    def test_refuses_duplicate(self, ssl_socket, groups):
        with pytest.raises(ValueError, match="duplicate named group"):
            ssl_socket.set_named_groups(groups)

    def test_refuses_unknown_name(self, ssl_socket):
        with pytest.raises(ValueError, match="unknown named group: 'brainpool'"):
            ssl_socket.set_named_groups(["secp384r1", "brainpool"])

    def test_list_mutated_during_conversion(self, ssl_socket):
        groups: list[int | str] = []

        class ClearingName(str):
            def lower(self):
                groups.clear()
                return str.lower(self)

        groups.extend([ClearingName("secp384r1"), "secp256r1", 29])
        ssl_socket.set_named_groups(groups)
        assert groups == []

    def test_socket_closed_during_conversion(self, nss_db_context):
        import nss.io as io
        from nss.error import NSPRError

        sock = ssl.SSLSocket(io.PR_AF_INET)

        class ClosingName(str):
            def lower(self):
                sock.close()
                return str.lower(self)

        with pytest.raises(NSPRError, match="socket is closed"):
            sock.set_named_groups([ClosingName("secp384r1")])

    def test_close_twice(self, nss_db_context):
        import nss.io as io

        sock = ssl.SSLSocket(io.PR_AF_INET)
        sock.close()
        sock.close()

    @pytest.mark.parametrize(
        "call",
        [
            lambda s, io: s.send(b"x"),
            lambda s, io: s.sendall(b"x"),
            lambda s, io: s.send_to(b"x", io.NetworkAddress(io.PR_IpAddrLoopback, 1)),
            lambda s, io: s.connect(io.NetworkAddress(io.PR_IpAddrLoopback, 1)),
            lambda s, io: s.bind(io.NetworkAddress(io.PR_IpAddrLoopback, 0)),
            lambda s, io: s.listen(),
            lambda s, io: s.accept(),
            lambda s, io: s.accept_read(1),
            lambda s, io: s.shutdown(),
            lambda s, io: s.set_socket_option(io.PR_SockOpt_Nonblocking, False),
            lambda s, io: s.get_socket_option(io.PR_SockOpt_Nonblocking),
            lambda s, io: s.get_sock_name(),
            lambda s, io: s.get_peer_name(),
        ],
        ids=[
            "send",
            "sendall",
            "send_to",
            "connect",
            "bind",
            "listen",
            "accept",
            "accept_read",
            "shutdown",
            "set_socket_option",
            "get_socket_option",
            "get_sock_name",
            "get_peer_name",
        ],
    )
    @pytest.mark.parametrize("use_ssl", [False, True], ids=["io", "ssl"])
    def test_io_on_closed_socket_raises(self, nss_db_context, call, use_ssl):
        # A closed socket, like the detached auth-certificate callback
        # socket, has no descriptor; NSPR I/O on it must raise, not crash.
        import nss.io as io

        sock = ssl.SSLSocket(io.PR_AF_INET) if use_ssl else io.Socket(io.PR_AF_INET)
        sock.close()
        with pytest.raises(ValueError, match="closed socket"):
            call(sock, io)
        assert "type=closed" in str(sock)

    def test_close_from_another_thread(self, nss_db_context):
        # close() releases the GIL inside PR_Close(); the setter must
        # never reach NSS with the descriptor close() is freeing.
        import sys
        import threading

        import nss.io as io
        from nss.error import NSPRError

        interval = sys.getswitchinterval()
        sys.setswitchinterval(1e-6)
        try:
            for _ in range(200):
                sock = ssl.SSLSocket(io.PR_AF_INET)
                started = threading.Event()
                errors: list[BaseException] = []

                def spin(sock=sock, started=started, errors=errors):
                    started.set()
                    while True:
                        try:
                            sock.set_named_groups(["secp384r1", "secp256r1"])
                        except NSPRError:
                            return
                        except BaseException as exc:
                            errors.append(exc)
                            return

                thread = threading.Thread(target=spin)
                thread.start()
                started.wait()
                sock.close()
                thread.join()
                assert errors == []
        finally:
            sys.setswitchinterval(interval)

    def test_nss_refusal_raises_nspr_error(self, ssl_socket):
        from nss.error import NSPRError

        # More groups than NSS has slots for
        with pytest.raises(NSPRError):
            ssl_socket.set_named_groups(list(range(1, 300)))
