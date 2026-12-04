# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Tests for the default protection pkcs12_export() applies."""

import subprocess

import pytest
from util import find_nss_tool

import nss.error as nss_error
import nss.nss as nss

db_passwd = "DB_passwd"
pk12_passwd = "PK12_passwd"
cert_nickname = "test_user"

# DER-encoded OBJECT IDENTIFIERs of the SHA-384 and SHA-1 digests
SHA384_OID_DER = bytes.fromhex("0609608648016503040202")
SHA1_OID_DER = bytes.fromhex("06052b0e03021a")


def password_callback(slot, retry):
    return db_passwd


def nickname_collision_callback(old_nickname, cert):
    return cert.make_ca_nickname(), False


def export_pk12(path, **kwargs):
    # Modern NSS distributions (Fedora 42+, RHEL 10+) have strict crypto
    # policies that can disable PKCS#12 encryption algorithms; skip there.
    try:
        pkcs12_data = nss.pkcs12_export(cert_nickname, pk12_passwd, **kwargs)
    except nss_error.NSPRError as e:
        message = str(e)
        if (
            "SEC_ERROR_BAD_EXPORT_ALGORITHM" in message
            or "Required algorithm is not allowed" in message
        ):
            pytest.skip(f"PKCS#12 export disabled by NSS crypto policy: {e}")
        raise

    path.write_bytes(pkcs12_data)
    return pkcs12_data


def list_pk12(path):
    result = subprocess.run(
        [find_nss_tool("pk12util"), "-l", str(path), "-W", pk12_passwd],
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout


@pytest.mark.xdist_group("pkcs12_serial")
class TestPKCS12ExportDefaults:
    @pytest.fixture(autouse=True)
    def setup(self, nss_db_context, tmp_path):
        nss.set_password_callback(password_callback)
        nss.pkcs12_enable_all_ciphers()
        self.pk12_path = tmp_path / "exported_test_user.p12"

    @pytest.mark.xfail(strict=True, reason="default not yet AES-256-CBC with SHA-384 MAC")
    def test_default_protection(self):
        pkcs12_data = export_pk12(self.pk12_path)
        listing = list_pk12(self.pk12_path)

        assert "Cipher: AES-256-CBC" in listing
        assert "KDF algorithm: HMAC SHA-384" in listing
        # pk12util does not print the MAC digest, so look for its OID in
        # the DER; no other part of the file carries the bare digest OIDs.
        assert SHA384_OID_DER in pkcs12_data
        assert SHA1_OID_DER not in pkcs12_data

    def test_default_export_imports(self):
        export_pk12(self.pk12_path)

        nss.pkcs12_set_nickname_collision_callback(nickname_collision_callback)
        slot = nss.get_internal_key_slot()
        pkcs12 = nss.PKCS12Decoder(str(self.pk12_path), pk12_passwd, slot)
        slot.authenticate()
        pkcs12.database_import()

        cert = nss.find_cert_from_nickname(cert_nickname)
        assert "CN=test_user" in str(cert.subject)

    def test_explicit_key_cipher(self):
        export_pk12(
            self.pk12_path,
            key_cipher=nss.SEC_OID_PKCS12_V2_PBE_WITH_SHA1_AND_3KEY_TRIPLE_DES_CBC,
        )
        listing = list_pk12(self.pk12_path)

        assert "Triple DES" in listing
        assert "AES-256-CBC" not in listing

    @pytest.mark.xfail(strict=True, reason="pkcs12_export() has no mac_alg yet")
    def test_explicit_mac_alg(self):
        pkcs12_data = export_pk12(
            self.pk12_path,
            key_cipher=nss.SEC_OID_PKCS12_V2_PBE_WITH_SHA1_AND_3KEY_TRIPLE_DES_CBC,
            mac_alg=nss.SEC_OID_SHA1,
        )
        listing = list_pk12(self.pk12_path)

        assert "Triple DES" in listing
        assert SHA1_OID_DER in pkcs12_data
        assert SHA384_OID_DER not in pkcs12_data
