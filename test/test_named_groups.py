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
