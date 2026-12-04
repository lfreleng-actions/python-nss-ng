# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Tests for the default parameters of key and PBE helpers."""

import pytest

import nss.nss as nss

pytestmark = pytest.mark.usefixtures("nss_db_context")


class TestRSAGenParamsDefaults:
    @pytest.mark.xfail(strict=True, reason="default key size not yet 4096")
    def test_default_key_size(self):
        assert nss.RSAGenParams().key_size == 4096

    def test_explicit_key_size(self):
        assert nss.RSAGenParams(key_size=2048).key_size == 2048


class TestPBEv2AlgorithmIDDefaults:
    @pytest.mark.xfail(strict=True, reason="default PRF not yet HMAC SHA-384")
    def test_default_prf_and_iterations(self):
        alg_id = str(nss.create_pbev2_algorithm_id())
        assert "Algorithm: HMAC SHA-384" in alg_id
        assert "Iteration Count: 600000" in alg_id
        assert "Algorithm: AES-256-CBC" in alg_id

    def test_explicit_prf_and_iterations(self):
        alg_id = str(
            nss.create_pbev2_algorithm_id(prf_alg=nss.SEC_OID_HMAC_SHA256, iterations=1000)
        )
        assert "Algorithm: HMAC SHA-256" in alg_id
        assert "Iteration Count: 1000" in alg_id
