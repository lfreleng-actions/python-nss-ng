<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: 2026 The Linux Foundation
-->

# Fuzzing design for the C extension

## Goal and scope

Exercise the C extension's handling of caller-controlled bytes and text,
starting with decoders that pass DER or PEM data into NSS. Run the extension
under AddressSanitizer (ASan), with compiler coverage instrumentation, so
native memory errors and paths through this repository's C code are visible.
This design targets the extension, not NSS or NSPR themselves.

Start with these Python-callable entry points, in priority order:

1. `nss.Certificate(data)` reaches `Certificate_init` in `src/py_nss.c`,
   which accepts a buffer and calls `CERT_ImportCerts`. Certificate DER is
   common untrusted input.
2. `nss.CertificateRequest(nss.SecItem(data))` reaches
   `CertificateRequest_init` and `CertificateRequest_init_from_SECItem` in
   `src/py_nss.c`, which decode a signed request and its ASN.1 contents.
3. `nss.decode_der_crl(nss.SecItem(data))` reaches `cert_decode_der_crl` in
   `src/py_nss.c`, which passes DER to `CERT_DecodeDERCrlWithFlags`. CRLs
   can be supplied by remote distribution points.
4. `nss.base64_to_binary(text)` and `nss.SecItem(text, ascii=True)` reach
   `nss_base64_to_binary` and `base64_to_SECItem` in `src/py_nss.c`. They
   handle base64 and optional PEM delimiters. Include truncated delimiters,
   line endings, embedded NULs, and malformed base64.
5. `certificate.signed_data`, after constructing a certificate, reaches
   `Certificate_get_signed_data` and `SignedData_new_from_SECItem` in
   `src/py_nss.c`. It decodes the certificate's DER with
   `SEC_ASN1DecodeItem`, adding a second ASN.1 path over accepted input.
6. `nss.ssl.SSLSocket(...).set_hostname(hostname)` reaches
   `SSLSocket_set_hostname` in `src/py_ssl.c`, which parses and IDNA-encodes
   a Python string before calling `SSL_SetURL`. This is useful
   wrapper/argument-boundary coverage, but is not a raw-DER parser and is
   lower priority than the byte decoders.

Use the existing test certificates and requests as valid seeds, plus small
malformed and boundary seeds. Keep seeds deterministic and checked into the
repository with the harness or an adjacent seed directory. Do not put
credentials, private production keys, or network-fetched material in the
corpus. The source has no direct Python-callable raw-key decoder suitable for
the first targets; add one only after identifying and documenting its public
call path.

`src/py_ssl.c` mostly wraps SSL configuration and socket operations. Its
hostname setter is included for wrapper coverage, but parsing TLS records and
certificates received during a handshake is performed by the linked NSS
library. With system NSS, those internal parser paths are not coverage-
instrumented. Fuzzing them would require a separately designed, deterministic
handshake harness and is not claimed by this first phase.

## Instrumented build

Build with Clang and compile the extension modules with
`-fsanitize=fuzzer-no-link,address`. `fuzzer-no-link` adds coverage
instrumentation without adding a libFuzzer `main`; Atheris supplies the
fuzzing runtime from Python. Use Meson's `b_sanitize=address` setting (or
equivalent compile and link arguments) for ASan instrumentation and runtime
linkage. The project already configures its extensions in `meson.build` and
uses `scripts/build_backend.py` as a thin PEP 517 wrapper around meson-python.
The wrapper re-exports meson-python's build hooks; the fuzz build should pass
Meson setup arguments through the backend rather than add fuzz-specific
behavior to the wrapper.

An implementation should first validate the exact backend settings with the
locked uv and meson-python versions. A starting command to test is:

```bash
CC=clang CFLAGS="-fsanitize=fuzzer-no-link" \
  uv sync --frozen --extra test \
  --config-setting=setup-args=-Db_sanitize=address
```

If that backend setting does not carry both compile and link options as
intended, add a narrowly scoped Meson fuzz option or pass explicit Meson
`c_args` and `c_link_args`; do not assume that setting `CFLAGS` alone links
ASan. Preserve the normal build path unchanged. CI needs Clang, Python
development headers, `pkg-config`, and the NSS/NSPR development packages:
`libnss3-dev` and `libnspr4-dev` on Debian/Ubuntu, or `nss-devel` and
`nspr-devel` on Fedora/RHEL. `nss-tools` is needed only if a harness uses
the test suite's certificate-generation tools.

Instrument this repository's extension, not the system NSS/NSPR libraries.
This keeps the build tractable and isolates findings to code this project
owns, but leaves memory errors and uncovered branches inside NSS and NSPR
outside ASan and coverage reports. Report that limitation with each result.
Instrument NSS itself only as a separate, explicitly scoped follow-up.

CPython is normally not ASan-linked. Preload Atheris's combined
`asan_with_fuzzer.so` runtime when running the harness. Preloading plain
Clang ASan can bind coverage symbols before Atheris's libFuzzer symbols and
silently disable native coverage. Resolve the combined runtime from the
installed Atheris package:

```bash
LD_PRELOAD="/path/to/atheris/asan_with_fuzzer.so" \
PYTHONMALLOC=malloc \
ASAN_OPTIONS="detect_leaks=0:allocator_may_return_null=1" \
  python path/to/harness.py path/to/seeds
```

Set `PYTHONMALLOC=malloc` for fuzzing and instrumented seed replay. This
disables CPython's pymalloc allocator, allowing ASan to track the individual
small allocations used by wrappers such as `SecItem` and detect boundary
errors that pymalloc arenas could otherwise hide.

During the pilot, verify the combined runtime's compatibility with the
instrumented extension, runner's Clang, and Python, and confirm native
coverage is collected. Leak detection is disabled initially to avoid reports
from process-global Python/NSS lifetime allocations; memory safety checks
remain enabled. `allocator_may_return_null=1` makes allocation failure an
input outcome rather than an unconditional process abort. Verify both
options against the runner before adopting them. Start with ASan; consider
UndefinedBehaviorSanitizer in a later phase after checking NSS/NSPR and
CPython compatibility and triaging any baseline findings.

## Harnesses and oracles

Recommend Atheris Python harnesses over C libFuzzer harnesses. The extension
is a Python package, the public entry points are Python methods and types,
and the organisation's existing reporting contract accepts tracked Python
harnesses. Atheris can drive those APIs and use its native-extension
instrumentation when the extension is built with `fuzzer-no-link`. Keep
`import atheris` inside the function that starts fuzzing so ordinary tests
can replay seeds without installing Atheris. Follow the central harness
contract: running from the repository root accepts replay files or seed
directories; each result depends only on the input; no network, credentials,
clock, randomness, or files outside a temporary directory; and a breach
raises out of the fuzzed function and exits non-zero.

Initialize NSS once per harness process with `nss.nss_init_nodb()` before
replay or fuzzing starts, not from the per-input callback and not inside its
malformed-input exception handler. This initialization is not idempotent;
an initialization failure must fail the harness rather than make valid
inputs look malformed. When the fuzz loop finishes, release native wrappers
and other NSS-backed objects before calling `nss.nss_shutdown()`. Keep known-
valid seeds and require each to reach its successful-decode oracle, so an
initialization or setup regression cannot pass by treating every input as a
rejection.

Use one focused harness per target family rather than a single harness that
mixes unrelated APIs. For each harness:

- Catch only the documented rejection errors for malformed input. Invalid
  DER passed to a native decoder should raise its documented
  `nss.error.NSPRError`; malformed PEM framing may raise the documented
  `ValueError`. Unexpected exceptions, `SystemError`, sanitizer reports,
  hangs, and crashes are findings, not expected rejections.
- For a successful certificate or request decode, access the parsed fields
  and check their types and values. For certificates, reparse `der_data`
  and compare stable semantic fields rather than requiring byte-for-byte
  identity if NSS canonicalizes the encoding. For requests, parse the same
  input twice and compare stable fields such as the subject and version.
- For successful signed-data decoding, verify that `data` and `signature`
  are `SecItem` values. Check that `algorithm` is an `AlgorithmID` and
  access its `id_oid` and `parameters` `SecItem` fields; do not convert the
  `AlgorithmID` itself to a `SecItem`.
- For a successful CRL decode, require a `nss.SignedCRL` result. This is
  the available success oracle because `SignedCRL` exposes no parsed
  fields or DER getter. Drop all references to the wrapper before
  `nss.nss_shutdown()`; its deallocator calls `SEC_DestroyCrl`. Do not
  call `delete_permanently()`, which changes certificate-database state.
  Include a known-valid CRL seed and require it to reach this success path.
- For base64/PEM, assert successful decoding returns a `SecItem` and that
  encoding then decoding the resulting bytes preserves the bytes. A
  documented decode error is acceptable for malformed text.
- For `set_hostname`, treat documented IDNA/argument validation errors as
  rejection; otherwise verify the getter returns the input after an IDNA
  encode/decode round trip, not the encoded ASCII hostname. Do not claim
  that this tests peer TLS record parsing.

Before adding harnesses, verify exception types and round-trip properties
against the current public API and test fixtures. Every seed must replay
under the normal test suite without importing Atheris.

## Execution and reporting

Prefer extending the organisation's central fuzz publisher with an opt-in
per-repository build profile. Dependencies, build command, and environment
then become explicit inputs to the existing isolated fuzz job. This reuses
the established daily schedule, harness contract, failure replay, signed
evidence, saved state, and publisher. The organisation's report recognizes
the repository when code scanning has a `fuzz` analysis. The profile requires
a coordinated change to the central repository, outside this issue, and
must remain opt-in with constrained packages and commands.

A repository-owned workflow is the alternative. It can install this
repository's NSS/NSPR dependencies and tune the Meson build without a
central change. However, it adds and maintains another workflow and
publisher path. It must not expose an upload token to repository code or an
untrusted build. It must preserve failure replay, signed evidence, saved
state, and the `fuzz` SARIF tool name; otherwise the organisation's report
will not count it.

The central workflow behavior described in the issue separates execution
from publication: the `fuzz` job runs repository code without secrets, and a
separate `publish` job holds the upload token. Keep that boundary whichever
option is chosen. Replay known failures before closing an alert; otherwise a
failure that has disappeared could be incorrectly marked resolved. Preserve
the signed evidence and saved state handled by the central
`.github/scripts/fuzz_evidence.py` and `fuzz_state.py` utilities. If a
repository-owned workflow is selected, it needs an equivalent review of that
security boundary and state lifecycle, not just a SARIF upload step.

The central workflow details in this section come from the contract provided
with this issue; the relevant implementation lives in
`lfreleng-actions/.github` and was not changed or independently verified for
this design. Confirm its current interfaces before implementing the profile.

## Resource budget

Start with a maximum input size of 1 MiB, a one-second per-input timeout,
and a 1 GiB process RSS limit. Pass equivalent Atheris/libFuzzer options
such as `-max_len=1048576`, `-timeout=1`, and `-rss_limit_mb=1024`, and
confirm the selected harness version accepts them. These are deliberately
below the central contract's ceilings of 10 seconds and 2 GiB per input to
leave room for sanitizer overhead and Python/NSS process state. Make the
limits explicit in the harness arguments and runner configuration; terminate
the job at a 15-minute fuzzing budget per repository, with up to five minutes
for build, seed replay, and evidence handling. Three initial harnesses can
each receive about five minutes of fuzzing time on the daily run. These are
starting bounds, not measured throughput: record actual runtimes and peak
RSS during the pilot, then adjust without exceeding the central limits or
starving the other repositories in the daily job.

## Phasing

Keep each phase as a separate issue and pull request of at most five
commits:

1. **Add the instrumented build and first certificate harness.** Add a
   reproducible Clang/Meson build profile, a secret-free CI fuzz job, one
   `Certificate` harness, and a small valid/invalid seed set. Acceptance:
   CI builds all required extension modules with ASan and coverage; the
   ASan runtime loads into CPython; all seeds replay with the stated oracle;
   the job has explicit time, input-size, and memory limits.
2. **Add the remaining decoder harnesses.** Add focused request, CRL,
   signed-data, and base64/PEM harnesses and deterministic seeds.
   Acceptance: each seed replays in the normal test suite without Atheris;
   documented malformed-input exceptions are distinguished from unexpected
   failures; findings include a reproducible input.
3. **Integrate with the central publisher.** Add the opt-in build profile,
   daily execution, SARIF publication, and state handling to the central
   integration chosen above. Acceptance: repository code runs without
   secrets; only the separate publisher can upload; known failures are
   replayed before alert closure; signed evidence and saved state are
   preserved; code scanning receives the `fuzz` tool analysis; the
   organisation's report counts the repository.

## Risks and questions for maintainers

- **Instrumenting NSS:** Keep system NSS/NSPR uninstrumented in the first
  release, but document that findings inside those libraries may be missed.
  Decide separately whether a supported instrumented NSS build is worth its
  maintenance cost.
- **ASan with the runner's CPython:** Validate the preload runtime and
  options on every supported runner architecture before making the job
  required. If the Python distribution is incompatible, select a compatible
  runner Python rather than silently dropping ASan.
- **Oracle contract:** Confirm the public exceptions and successful decode
  invariants before enforcing them. Avoid broad exception catches that turn
  regressions into successful fuzz iterations.
- **Seeds and private material:** Keep fixtures synthetic or from the
  repository's existing test corpus; review licenses and ensure no private
  key or secret enters SARIF artifacts.
- **Budget:** Treat the initial limits as estimates. Measure real daily
  runtime and sanitizer RSS in the pilot, then tune within the central
  contract.
- **Integration ownership:** Prefer the central opt-in profile for consistent
  isolation and reporting. If maintainers choose a repository workflow
  instead, require a security review of its job permissions and token
  boundary before enabling publication.

## References in this repository

- [`meson.build`](../meson.build) and
  [`scripts/build_backend.py`](../scripts/build_backend.py): extension build
  and PEP 517 backend.
- [`src/py_nss.c`](../src/py_nss.c) and
  [`src/py_ssl.c`](../src/py_ssl.c): native entry points.
- [`doc/TESTING.md`](../doc/TESTING.md): dependencies, tests, and certificate
  fixtures.
- [Atheris native-extension instrumentation
  guidance](https://github.com/google/atheris#instrumenting-native-extensions)
  and [Clang AddressSanitizer
  documentation](https://clang.llvm.org/docs/AddressSanitizer.html): verify
  the compiler flags and runtime setup during implementation.
- [Meson built-in
  options](https://mesonbuild.com/Builtin-options.html): `b_sanitize` and
  compiler/linker argument settings.

## Appendix: Runner build probe

The runner initially lacked the NSS and NSPR development packages, so the
first regular build could not resolve the `nss` pkg-config dependency.
Installing the packages below allowed the normal (not fuzz-instrumented)
extension build and test suite to run:

```bash
sudo apt-get update
sudo apt-get install -y libnss3-dev libnspr4-dev
uv sync --frozen --extra test --no-editable
uv run --no-sync pytest -q
```

The build used system NSS 3.120. The test suite reported 532 passed and 35
skipped. No ASan/coverage-instrumented build was attempted; the Meson and
runtime setup above remains a proposal to validate in the first
implementation phase.
