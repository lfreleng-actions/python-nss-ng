<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: 2026 The Linux Foundation
-->

# Restricting TLS Key-Exchange Groups

An `nss.ssl.SSLSocket` offers or accepts the TLS key-exchange groups
(named groups) NSS enables by default. A security profile, such as
CNSA 2.0, may need a connection to use one group, or to prefer a
post-quantum hybrid group. `SSLSocket.set_named_groups()` sets the groups
a socket may use, and `SSLChannelInformation.kea_group_name` reports the
group a handshake chose.

## Choosing groups

Pass `set_named_groups()` a non-empty sequence of groups, most preferred
first. Each item is one of:

- an `ssl_grp_*` constant, for example `ssl.ssl_grp_ec_secp384r1`;
- a constant name or IANA TLS Supported Groups name, as a string, in any
  case, for example `'secp384r1'`;
- an integer IANA code point, passed to NSS as given, for a group this
  module has no constant for yet.

The list replaces NSS's defaults: the socket uses no group the list does
not name. It does not change the cipher suites, though, and a TLS 1.2
suite without an ephemeral key exchange, such as a `TLS_RSA_*` suite,
uses no named group at all. Such a handshake succeeds whatever the list
says, and reports `kea_group` 65537, NSS's `ssl_grp_none`. To make every
handshake use a group from the list, require TLS 1.3, or disable those
suites with `set_cipher_pref()`.

A server picks the first group in its own list that the client also
offers, so the server's order decides between groups both peers allow.
Call it before the handshake; a listening socket passes the setting to
the sockets it accepts.

`ssl.named_group_from_name()` and `ssl.named_group_name()` convert
between names and values.

| IANA name            | Constant                            | Value |
| -------------------- | ----------------------------------- | ----- |
| `secp256r1`          | `ssl_grp_ec_secp256r1`              | 23    |
| `secp384r1`          | `ssl_grp_ec_secp384r1`              | 24    |
| `secp521r1`          | `ssl_grp_ec_secp521r1`              | 25    |
| `x25519`             | `ssl_grp_ec_curve25519`             | 29    |
| `ffdhe2048`          | `ssl_grp_ffdhe_2048`                | 256   |
| `ffdhe3072`          | `ssl_grp_ffdhe_3072`                | 257   |
| `ffdhe4096`          | `ssl_grp_ffdhe_4096`                | 258   |
| `ffdhe6144`          | `ssl_grp_ffdhe_6144`                | 259   |
| `ffdhe8192`          | `ssl_grp_ffdhe_8192`                | 260   |
| `SecP256r1MLKEM768`  | `ssl_grp_kem_secp256r1mlkem768`     | 4587  |
| `X25519MLKEM768`     | `ssl_grp_kem_mlkem768x25519`        | 4588  |
| `SecP384r1MLKEM1024` | `ssl_grp_kem_secp384r1mlkem1024`    | 4589  |

The three ML-KEM hybrid groups exist when the NSS that python-nss-ng
builds against provides them. On an older NSS their constants are absent,
and their names raise `ValueError`.

## Allowing only secp384r1

```python
import nss.io as io
import nss.ssl as ssl

sock = ssl.SSLSocket(io.PR_AF_INET)
sock.set_ssl_version_range("tls1.3", "tls1.3")
sock.set_named_groups(["secp384r1"])
# ... set the hostname and callbacks, then connect

info = sock.get_ssl_channel_info()
print(info.kea_group_name)  # secp384r1
```

Every TLS 1.3 handshake agrees a key-exchange group, so a peer that does
not allow `secp384r1` fails the handshake. Without the version range, a
TLS 1.2 handshake with a `TLS_RSA_*` suite would still succeed, using no
group.

## Preferring a post-quantum hybrid group

A hybrid group needs TLS 1.3 on both peers. This client prefers
`SecP384r1MLKEM1024` and falls back to `secp384r1` against a server
that lacks the hybrid group:

```python
import nss.io as io
import nss.ssl as ssl

sock = ssl.SSLSocket(io.PR_AF_INET)
sock.set_ssl_version_range("tls1.3", "tls1.3")
sock.set_named_groups(["SecP384r1MLKEM1024", "secp384r1"])
# ... set the hostname and callbacks, then connect

info = sock.get_ssl_channel_info()
print(info.kea_group, info.kea_group_name)  # 4589 SecP384r1MLKEM1024
```

`kea_group_name` reports a group this module has no name for as its
decimal code point.
