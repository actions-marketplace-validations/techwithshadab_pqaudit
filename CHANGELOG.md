# Changelog

All notable changes to **`pqaudit`** are documented here.
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- **The Homebrew command in the docs did not work.** Homebrew no longer installs a formula from a URL. This
  repository is now a tap: `brew tap techwithshadab/pqaudit https://github.com/techwithshadab/pqaudit`, then
  `brew install techwithshadab/pqaudit/pqaudit`. The formula was also still at 1.0.2.
- The README's command for checking the attestation of an install gave `gh` a folder, and it needs a file.
- The description of the MCP tool `audit_path` still said 11 languages and 6 server configs. It is 12 and 7.

### Added
- The install commands in the docs run in CI every week, against what is published.

## [1.1.0] - 2026-12-23

pqaudit now follows source code to the library call in twelve languages, where it used to do that only in Python. It
answers correctly for TLS servers it got wrong before, and tests its own fixes on the server they are for.

**When you upgrade:**
- Expect more findings and a lower score for the same project. Write a new baseline, or use `--baseline` with
  `--fail-on` to count only what is new.
- If an AI agent uses the MCP server on files outside the folder it starts in, or on internal hosts, add `--root` or
  `--allow-private`.
- `remediate --apply` now returns 1 when a file still needs attention.

### Added
- **Algorithm names are followed from file to file** in Java, Kotlin, Go, JavaScript and TypeScript. A constant
  in another class, a helper that takes the algorithm as an argument, `new Digester("MD5")`, an enum with
  `OLD("DES/ECB/PKCS5Padding")` and a method that gives back a name all lead to a finding, on the line that
  names the algorithm. On nine projects not looked at before, that and the new rules below added 47 findings,
  all of them right.
- **Container images and compiled programs.** pqaudit reads `docker save` archives, OCI archives and OCI
  folders layer by layer, so what a later layer replaced or deleted is not reported. In programs and libraries
  it finds OpenSSL, LibreSSL, GnuTLS, Mbed TLS, AWS-LC, OpenSSH, Go, rustls, Java and Bouncy Castle with their
  version, and says whether that version has hybrid key exchange and whether it is on by default. Layers
  packed with zstd need Python 3.14.
- **HTTP/3, DNS over QUIC and databases on the wire:** `--host h3://`, `doq://`, `postgres://`, `mysql://`,
  `ldap://` and `ldaps://`.
- **IPsec configs:** `swanctl.conf`, `ipsec.conf` and Libreswan connections, with the change that adds ML-KEM.
- **Key inventory of Google Cloud KMS and Azure Key Vault** with `--gcp-project` and `--azure-vault`.
  Read-only, experimental, and with nothing to install.
- **Key names of AWS KMS, Google Cloud KMS and Azure in code**, lists of JOSE algorithms and TLS suites, and
  Go private keys whose type the file declares.
- **Fixes are tested on real servers in CI**, on Linux and macOS: nginx, Apache, HAProxy, Caddy, Envoy,
  PostgreSQL and OpenSSH. The old setting has to be fixed, the server has to start and answer, and `confirmed`
  has to mean hybrid on the wire.
- **`remediate --apply` tests what it writes.** Each file is saved, changed, given to the server's own test
  (`nginx -t`, `sshd -t`, `haproxy -c`, `apachectl -t`, `caddy validate`, `postgres -C`, `envoy --mode
  validate`) and scanned again. A change the server refuses is taken back and the next best one is tried, so
  an OpenSSH 9.6 gets `sntrup761` and an nginx with OpenSSL 3.0 gets everything but the hybrid group. Files
  outside the server's own config folder are tested only with `--test`, because a config can load code.
  `--no-test` and `--require-test` change the rest. The exit code is now 1 when a file needs attention.
- **`pqaudit verify-fix`** scans a changed file or probes a server again and answers fixed, not fixed or not
  checked, on its own or against an earlier report.
- **One reason for every server without hybrid key exchange:** not offered, offered but not preferred, no
  TLS 1.3, software too old, or blocked on the way, each with one fix. It is in the text and Markdown reports
  and in the new `hybrid_gap` field.
- **Fixes for Terraform, CloudFormation and Envoy:** AWS load balancer policies move to the matching hybrid
  one, Google SSL policies stop deferring it, CloudFront drops TLS 1.0 and 1.1, and Envoy gets
  `X25519MLKEM768` in `ecdh_curves`. Changes that would replace a key or need a decision, such as an ML-DSA
  certificate from cert-manager or an ML-DSA key in AWS or Google KMS, are listed as steps with the text to use.
- **Two MCP tools:** `verify_fix`, and `evaluate_policy`, which gives a result for every rule of a pack.
- **Policy results rule by rule, each with its source.** A result also says whether the document asks for the
  rule or pqaudit adds it to every pack, and a rule with nothing to test it on is `not_checked`.
- **Detection rules as JSON files**, for an in-house library or a contribution, with `--rules` and
  `pqaudit check-rules`. See the [guide](docs/guides/rule-files.md). The first one covers Google Tink for Java.
- **CycloneDX 1.7** with `--cbom-spec 1.7`, which names algorithm families and curves. 1.6 stays the default.
- **The TLS probe runs against a published scanner lab in CI**, with 16 servers whose key exchange is known.
  It gives 59 answers and none is wrong.
- **Source code scanning that follows the code, in twelve languages.** Outside Python, pqaudit used to match
  a short list of calls line by line. It now follows imports, constants, variables and one level of helper
  function to the library call, and reads the algorithm, key size and curve from it. It knows the standard
  crypto library and the common packages of each language, listed in the
  [scanner guide](docs/guides/scanners.md). Of 590 uses judged correct on projects nobody had looked at, 1.0.5
  reports 110.
- **Measured accuracy, per language, with every judgement published:** see [accuracy](docs/guides/accuracy.md).
  A finding is nearly always right. How much is found runs from about a third in C and C++ and six in ten in
  Python to over nine in ten in Java, JavaScript, PHP and Swift.
- **Protocol settings in code:** TLS versions, cipher suites and key exchange groups, and SSH key exchange
  names. A list of suites counts once per file and algorithm.
- **`audit --baseline report.json`** makes `--fail-on` and `--policy` count only findings that are not in an
  earlier report, so a gate can be turned on in a codebase that already has some. The report lists what is
  new, and SARIF results carry `baselineState`. The GitHub Action has it as `new-only`.
- **Composite ML-DSA certificates (RFC 10073)**, all 18 identifiers, and X-Wing, KMAC, HMAC and more names.
- **`openssl.cnf`** and PostgreSQL's `ssl_groups` are read. OpenSSL 3.5 group lists are read the way OpenSSL
  reads them, with `/`, `*`, `?` and `-`.
- **CVE-2026-2673:** a group list that changes OpenSSL's `DEFAULT` can make versions 3.5.0 to 3.5.5 and 3.6.0
  to 3.6.1 settle for a classical group. It is a low-confidence finding, because a configuration file does not
  say which OpenSSL reads it.
- An adapter for the independent benchmark groundtruth-pqc, in `scripts/groundtruth_adapter.py`.
- **For Python programs:** `probe_key_exchange()` and `KeyExchangeProbe`, `MCPAccess`, and `addresses=` on the TLS
  and SSH probe functions to pin a connection to addresses the caller has already checked.

### Fixed
- **`--discover-ct` failed on every domain**, in every release so far.
- **Envoy fixes were wrong for some ways to write the config:** quoted group names, `tls_params: { ... }` on one
  line, and JSON. A quoted list was even called confirmed without hybrid.
- **A PostgreSQL 18 config could be tested by PostgreSQL 16**, and good fixes for a server with its own OpenSSL
  were taken back, because the system's was asked. On macOS the server's own library is found as well.
- **Apache files were called broken when only the test had failed.** On Debian and Ubuntu `apachectl` stops for an
  ordinary user while Apache is not running, and on Red Hat systems it takes no file to test. pqaudit now asks
  Apache itself, and says so when a test could not run.
- PostgreSQL's minimum is raised to TLS 1.2 and no longer to 1.3, which would have shut out clients that a
  fix is meant to keep.
- Short cipher names such as `AES128-SHA` are reported as the RSA key exchange they stand for.
- AWS KMS keys of the types ML-DSA, ML-KEM and Ed25519 were listed as unknown.
- Go code that asks which curve it has, as in `case ecdh.P256():`, and a library that defines its own names are
  no longer findings.
- A table that turns names into constants, as in `"VersionTLS10": tls.VersionTLS10`, offers a choice and makes none, so
  it is no longer a finding. curl, Traefik and others got a low score for such tables.
- `verify-fix` looks at a source file together with its project. On its own, a caller could look fixed while the
  helper it calls still uses the old algorithm.
- A folder that cannot be read costs only itself, with a warning, and no longer the whole scan.
- **A patch could stop a server from starting.** `KexAlgorithms` was added at the end of `sshd_config`, which
  is inside a `Match` block when there is one, and sshd refuses that. The patch also used a `sntrup761` name
  that OpenSSH before 9.9 does not know. The line now goes before the first `Match`, with the older name.
- **A patch could lock clients out.** Key exchange lists were replaced. The groups and names a config already
  allows now stay, behind the hybrid one, and a new `KexAlgorithms` line keeps OpenSSH's defaults.
- **RSA signatures were described as data that can be recorded now and read later.** Nobody can do that to a
  signature. RSA that signs is now rated as signing, like ECDSA. All the token algorithms from `RS256` to `PS512` are
  rated alike, where only three were known before. RSA in a TLS suite counts as authentication or as key exchange,
  in code as in configs, and the second is no longer hidden by the first. An algorithm that costs points at `P1` is
  not charged again for its less urgent uses.
- **Strong cipher lists were called weak and replaced**, because `-SHA384` was read as SHA-1.
- **An nginx block on one line got no patch**, and `ssl_protocols TLSv1.3 TLSv1;` was taken for safe.
- `remediate` adds no `curves` line to a Caddyfile. Caddy offers hybrid by default from 2.10, and an older
  one refuses the name.
- **A config that lists the hybrid group first is no longer told to turn hybrid on.** The classical groups
  behind it, and the cipher suites that only TLS 1.2 uses, are `P3`. RSA and ECDSA named in a cipher suite are
  authentication, so they are `P2`, and `TLS_RSA_WITH_...` is reported as the RSA key exchange it is.
- **AWS policies with `-PQ-` in their name were reported as classical**, and CloudFront as unverified. Both are
  now read as hybrid, and a listener without a policy as the TLS 1.0 one that AWS gives it.
- **With two or more `--path` arguments, findings could disappear.** Locations are relative to the path, so
  `a/app.py:5` and `b/app.py:5` were taken for the same place. Locations now start with the path given when
  there is more than one.
- **`pqaudit diff` reported a finding as resolved and added when code above it moved it to another line.**
  Findings in one file are now matched by algorithm and nearest line.
- **SHA-256 is no longer a finding.** NIST IR 8547 plans no transition for it. The same goes for SHA3-256 and
  SHAKE128, and for BLAKE2s and SM3, which are as strong. CNSA 2.0 still accepts only SHA-384 and SHA-512, and
  `--policy cnsa-2.0` says so.
- **HMAC with SHA-1 or MD5 was reported as broken.** Collisions do not break HMAC, so it is now a planned
  change (`P2` or `P3`) and not an immediate one.
- A CBOM gives the line number in CycloneDX's own `line` field, and no longer as part of the file name.
- Code that only asks about an algorithm is not a finding: comparisons, `case` labels, Go maps keyed by
  algorithm, and lists named for what they refuse, such as `unsupportedProtocols`.
- Tests inside Rust source files, Android instrumentation tests and `*IT.java` count as tests.
- **A TLS server that supports hybrid but picks a classical group is no longer reported as having no
  hybrid support.** One handshake shows what a server picked, not what it can do. When it picks a
  classical group, pqaudit now asks again offering only post-quantum groups and reports one of
  `negotiated`, `supported_not_preferred`, `not_found`, `blocked` or `unknown` in the new `pq_status`
  field. The advice for `supported_not_preferred` is to reorder the group list, not to upgrade.
- **An untrusted certificate no longer hides the key exchange.** A self-signed, expired or
  private-CA certificate used to turn the whole result into an error. Trust is now reported
  separately in `cert_trusted` and `cert_trust_error`.
- **Servers that accept only ML-KEM-1024 groups were reported as errors**, and failed
  `--require-pq-kex`, whenever the local OpenSSL did not know the group. The raw handshake now
  decides, so CNSA 2.0 style deployments pass.
- **A TLS alert was reported as a firewall dropping the handshake.** An alert is a refusal. A drop is
  now reported only when the large hybrid handshake goes unanswered twice and a small classical one
  is answered.
- **NIST IR 8547 is cited as final (27 October 2026).** Ed25519, Ed448, X25519 and X448 showed only the
  2035 date; the final report deprecates them after 2030 like the rest.
- **CNSA 2.0 dates come from NSA's October 2026 FAQ:** new acquisitions from 1 January 2027, phase-out
  by 31 December 2030, mandated use by 31 December 2031. pqaudit still printed 2025-2033.
- **`sntrup761` was labelled "Hybrid X25519MLKEM768" by `classify` and in SSH configuration scans.**
  It has its own entry, citing RFC 9941. `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` have theirs too.
- **Kyber, Dilithium and SPHINCS+ were reported as ML-KEM, ML-DSA and SLH-DSA.** They are superseded
  drafts that do not interoperate with the final standards, and are now `P2` findings.
- **Classic McEliece was reported as needing no action.** BSI advised against new use on 29 September
  2026, so it is now a `P3` finding. No practical attack is known.
- FN-DSA and HQC are described as unpublished; no public draft of either exists yet.
- **An nginx block written on one line was not read at all**, as in `server { ssl_protocols TLSv1.1; }`.
  Directives are now found wherever they sit on a line, and commented-out ones are ignored.
- Certificates and keys for ML-KEM, for eight more SLH-DSA parameter sets and for the pre-hash variants
  are named instead of reported as unknown.
- `cert_subject` was empty for a certificate this machine does not trust.
- A packet capture whose client offered only ML-KEM-1024 or only the Kyber draft was labelled
  X25519MLKEM768.
- Findings in the second and later cert-manager documents of a YAML file pointed at the wrong line.
- On Python 3.10, a comment after a table name or a `[[table]]` in `pyproject.toml` could make pqaudit
  read the wrong part of the file as dependencies.
- The README said sslyze and testssl.sh cannot see ML-KEM when the local OpenSSL is old. They can. The
  comparison was rechecked against each project and now includes the other tools named pqaudit.
- The README benchmark table carried `1.0.0` results for four projects under a `1.0.5` heading.

### Security
- **One file could stall a scan for minutes or stop it.** 40,000 blank lines in an `nginx.conf` took
  half a minute, other formats slowed down in the same way, and a Python or JSON file nested deeply
  enough ended the scan with a traceback. That matters when pqaudit runs on pull
  requests from people you do not know. Scan time now grows in line with file size, and a file a
  scanner cannot cope with is named in a warning while the rest of the scan carries on.
- **Source code could still stall a scan.** One long constant used thousands of times was read again at every
  use: a 200 KB Python file took over five minutes. Long `a.b.c` names, C files with many calls, and files with
  thousands of small functions in Java, Kotlin, C or Ruby had the same problem. Each file is now indexed once,
  and a 200 KB file of this kind takes a second or two.
- **A server that sends one byte at a time can no longer hold a TLS, STARTTLS or SSH probe open.** The
  timeout now covers the whole exchange, where it used to restart with every byte.
- **The MCP server reads only the folder it starts in, plus folders given with `--root`.** It used to
  accept any path. If it is started in the root of the disk, as some desktop apps do, the file
  tools stay off until a `--root` is given.
- **The MCP probe tools refuse loopback, private, link-local and cloud metadata addresses** unless the
  server is started with `--allow-private`. The name is resolved once and the connection goes to the
  checked address.
- GitHub Actions are pinned to commit hashes, in this repository's workflows and in the published
  action. OpenSSF Scorecard runs weekly.

### Changed
- **The default planning horizon is the time left until 2035**, after which NIST IR 8547 disallows RSA, elliptic
  curves and Diffie-Hellman: 9 years in 2026. It was a fixed 10. Every report prints the number and where it
  came from. `--horizon`, `pqaudit.toml` and `--org-profile` override it as before.
- **Scores go down for projects with much cryptography outside Python**, because more of it is found. The
  [benchmark](docs/reports/oss-benchmark-2026.md) explains each change.
- `--require-mlkem`, `cnsa-2.0` and `eo-14412` now reject a TLS server that negotiates only the
  withdrawn Kyber draft.
- `--require-pq-kex` now judges an endpoint with an untrusted certificate on its key exchange, where it
  used to fail on the certificate error. The certificate problem is printed next to the verdict.
- An expired certificate on a probed endpoint is now a `P0` finding instead of a probe error.
- `cnsa-2.0` now warns about the ML-KEM hybrids. The suite requires ML-KEM-1024 on its own; NSA's FAQ
  advises against hybrids outside the profiles it recommends.
- A release is published only when the tag matches the version in the package.
- The MCP server answers an unknown protocol version with the newest one it supports, names every
  policy pack in its tool descriptions, and caps probe timeouts at 30 seconds.
- The published action uses `setup-python` v7, `upload-sarif` v4 and `github-script` v8, which run on
  Node 24.
- The leaderboard is republished only when a verdict or a score changes, names the change in the pull
  request, and marks project scores as provisional.

## [1.0.5] - 2026-12-20

### Fixed
- **`pyproject.toml` dependencies were parsed differently on Python 3.10.**
  `tomllib` arrived in 3.11; the 3.10 fallback matched every quoted string in the
  file, so keywords, trove classifiers, URLs, the licence, the README filename and
  the author's name were all read as declared dependencies. pqaudit's own manifest
  produced 41 of them, one being `cryptography` -- so the zero-dependency tool
  reported itself as depending on a crypto library, and the same repository scored
  differently depending on which interpreter audited it. CI runs the self-audit on
  3.12, where the real parser is used, which is why this survived. The fallback now
  reads only `[project] dependencies`, the arrays under
  `[project.optional-dependencies]`, and the Poetry dependency tables including
  groups. A parity test asserts the two paths agree wherever `tomllib` exists.

  One consequence is worth stating plainly: that false positive was the only
  finding left in this repository, so pqaudit's own default-scope audit now
  reports no cryptographic assets rather than a score. With test fixtures
  included (`--scan-tests`) it is 100/100 (A) over 14 verified-clean assets.
- **`--fail-on` now accepts the casing the tool itself prints.** Severities are
  reported as `P0` everywhere (`Summary: P0=3`, `[P0 (Immediate)]`), but the gate
  accepted only lowercase, so `--fail-on P0` -- copied straight off the screen --
  exited with an argparse error. In CI that reads as a broken pipeline rather than
  a failed gate. All four subcommands carrying the flag are fixed: `audit`,
  `diff`, `pcap` and `aggregate`. Invalid levels are still rejected.
- **The leaderboard page credited `pqaudit v1.0.3`** after 1.0.4 shipped, because
  the committed page is generated and was not regenerated at release.
- **Indentation was dropped from the rendered terminal demo.** The SVG relied on
  `xml:space="preserve"`, which several rasterisers ignore, flattening the score
  waterfall and the nested `Detail:`/`Action:` lines to the left margin. Leading
  whitespace is now an explicit `x` offset, so the asset renders correctly
  everywhere rather than only in renderers that honour the attribute.

### Changed
- **The README demo is a real captured run and no longer names a version.** It
  had silently fallen behind twice; omitting the banner line makes it correct at
  every release instead of needing regeneration at each one.
- **The leaderboard no longer describes itself as refreshed every Monday.** The
  schedule moved to daily for the launch window; the page, the workflow name and
  its pull-request text said otherwise.

### Added
- **A staleness guard for generated artifacts** (`tests/test_generated_assets_not_stale.py`).
  Three shipped artifacts went stale at a release boundary -- the terminal demo,
  the leaderboard page and the floating `v1` tag -- and each was caught by eye
  after merge. The leaderboard page is now checked against `pqaudit.__version__`
  in CI, with the regeneration command in the failure message.
- **A supply-chain section in `SECURITY.md`** covering Trusted Publishing, build
  provenance attestations with the `gh attestation verify` command, SHA-256
  checksums, the self-audit CBOM shipped with each release, and how to confirm
  the zero-dependency claim from a clean environment rather than from the repo.

## [1.0.4] - 2026-12-20

### Added (AWS control-plane inventory, experimental)
- **`--aws-region` inventories AWS KMS keys and ACM certificates**, read-only.
  Keys and certificates managed by a cloud provider never appear in source or
  configuration, so a repository scan cannot see them. Only `List*` and
  `Describe*` calls are made. AWS-managed KMS keys are skipped, because a
  customer cannot rotate them. Weak ACM material is classified through the same
  path as everything else, so an `RSA_1024` certificate or a `SHA1WITHRSA`
  signature escalates to P0.
- **SigV4 request signing on the standard library** (`pqaudit/awssig.py`), so
  reaching an AWS API adds no runtime dependency. It is verified against AWS's
  published test vectors: the documented signing-key derivation and the
  `get-vanilla` case from the SigV4 test suite.
- Marked **experimental**: the module is unit-tested against recorded API
  responses, including pagination, HTTP errors, malformed responses and a test
  asserting no mutating call is ever issued, but it has not been exercised
  against a live AWS account.

### Added (Go and TypeScript precision)
- **Comments and documentation strings are no longer findings.** Non-Python
  source was matched line by line, with comments recognised only at the start of
  a line, so `/* we removed "crypto/md5" last year */` was reported as a real
  import and `const note = 'never call createHash("sha1")'` as a real call. A
  new `pqaudit/srcmask.py` blanks comments and data strings while preserving
  every byte offset, so rules and reported line numbers are unchanged, and
  `pqaudit: ignore` directives are still read from the original line. In
  configuration formats (`.tf`, `.yml`) an assigned string is the configuration
  itself and is never masked.
- **RSA key sizes are extracted for Go and TypeScript**, including calls spanning
  several lines, which a line-based scan could not see. `rsa.GenerateKey(rand.Reader,
  1024)` and `{ modulusLength: 1024 }` now carry the same `classically weak < 2048
  bits` marker the Python AST scanner emits, so they escalate to P0 while a
  4096-bit key does not. Previously both sizes produced an identical finding.

### Fixed (scanner hygiene)
- **Generated output is no longer scanned.** A documentation build embeds the
  prose of the docs, including the insecure examples a security project
  documents on purpose, so scanning it reported pqaudit's own teaching material
  as production findings. Auditing this repository scored **58/100 (D)** with a
  P0 from `site/search/search_index.json`, against **90/100 (A)** for the same
  tree without build output. `site`, `_site`, `_build`, `.docusaurus`, `.next`,
  `.nuxt`, `.svelte-kit`, `.angular`, `storybook-static`, `htmlcov`, `.cache`,
  `.parcel-cache` and `.turbo` join the skip list.
- **Coverage now counts what was inspected, not what was broken.** Planes were
  credited only when they produced findings, so a clean codebase reported lower
  coverage than a careless one: this repository's own source read as
  `Partial (20%) - 1/5 planes; not verified: code` despite the code plane being
  scanned in full. Walking a path now marks its filesystem planes inspected, and
  live transport still requires an actual probe.
- **Coverage percentages no longer contradict the plane list.** The AI/agentic
  plane could inflate a five-plane denominator, producing
  `Partial (100%) ... 5/5 planes; not verified: live_transport`.
- **Maturity requires an inventory.** With coverage no longer gated on findings,
  an empty directory would otherwise have climbed to L2. Finding no cryptography
  is not maturity, so it reports L0 with `No cryptography discovered`.
- **`--scan-tests` and `--score-tests`** replace `--include-tests` and
  `--include-test-paths`, which differed by one word and one meaning: one
  decides whether test paths are walked, the other whether what is found there
  counts against the score. The old spellings still work.

### Fixed
- **The floating `v1` tag now follows each release.** It still pointed at the
  1.0.2-era commit, so workflows using the documented
  `uses: techwithshadab/pqaudit@v1` ran code affected by
  [GHSA-3v92-jxw9-9cfw](https://github.com/techwithshadab/pqaudit/security/advisories/GHSA-3v92-jxw9-9cfw)
  even after 1.0.3 shipped. The release workflow now moves the major tag to each
  published release, and the pinned `rev:` in the pre-commit examples is current.

### Changed
- **Dropped the "PostQuantum Commons" project-vehicle name.** It no longer appears
  in CLI output, reports, documentation, the Docker label, the GitHub Action
  manifest or the Code of Conduct. Human-readable output now carries the tool and
  version only; the machine-readable `organization` field in JSON reports, the CBOM
  `publisher` and the `pqaudit.ORGANIZATION` constant are set to `Shadab Hussain`,
  and the published JSON schema's `const` is updated to match. The SARIF tool name
  is now plain `pqaudit`.

## [1.0.3] - 2026-12-20

### Fixed (security)

See [SECURITY.md](SECURITY.md#security-advisories) for the advisory covering the
two remediation defects below, which affect 1.0.0 through 1.0.2.

- **`remediate --apply` no longer rewrites source and documentation files.** The
  config-format detector sniffed file content for directives such as `Ciphers`
  or `ssl_protocols` without checking the file could be a config, so a Python
  module, Markdown page or JSON file that merely mentioned one was rewritten as
  a server config. An OpenSSH match appended a `KexAlgorithms` line to the end
  of the file, leaving a Python module with a `SyntaxError`; `pqaudit remediate
  . --apply` on an ordinary repository was enough to trigger it. Content
  sniffing is now confined to names that could plausibly be configs, while
  `sshd_config`, `nginx.conf` and friends are still detected by name.
- **Configs that are not valid UTF-8 are remediated instead of silently
  skipped.** The scanner reads with `errors="ignore"` and reported such a file
  as P0, while remediation read strict UTF-8 and skipped it without a word, so
  `remediate --apply` left a flagged finding unfixed and said nothing.
  Remediation now falls back to latin-1, which maps every byte 1:1, so an
  accented comment is patched and written back byte-for-byte. A UTF-8 BOM is
  preserved.
- **Repeated `remediate --apply` runs no longer destroy the backup.** `.bak`
  files matched the `sshd_config` name check, so a later run patched the backup
  itself and wrote a fresh `.bak.bak`. After two runs the file a user would
  restore from held patched content, and the untouched original survived only
  in a deeper `.bak.bak.bak`. Backups and patch leftovers (`.bak`, `.orig`,
  `.rej`, `.swp`) are now excluded from remediation entirely.
- **Backups no longer widen file permissions.** A `0600` config produced a
  world-readable `0644` backup. The backup now takes the source file's mode.
- **CRLF line endings are preserved.** Patching a config edited on Windows
  rewrote every line in the file to LF. The newline convention already on disk
  is now matched, for both the patched file and its backup.
- **`remediate --apply` no longer writes outside the scanned tree.** Remediation
  discovery walked the tree with `rglob` instead of the symlink-skipping walker
  the other scanners use, so a symlink named `sshd_config` pointing anywhere on
  the filesystem became a remediation target, and `--apply` wrote through it
  (along with its `.bak`). Pointing the tool at an untrusted tree, such as a
  fork's pull request in CI or an extracted archive, therefore allowed a write
  to an arbitrary path. Symlinks are now skipped during discovery, and
  `apply_remediation_patches` takes a `root` and validates every target before
  writing any of them, aborting the whole run on an escaping path. The CLI
  passes the scanned path as that root.
- **`aiscan` no longer follows symlinks** when collecting MCP configuration
  files, so a scanned tree cannot pull in configuration from outside it.
- **Packet captures are now size-capped.** `scan_pcap_file` read an entire
  capture into memory with no limit, while every other reader had one
  (1 MiB per file in `filescan`, 50 MiB in `archivescan`). Captures are
  routinely multi-gigabyte, so an oversized or hostile file could exhaust
  memory. The limit is `MAX_PCAP_BYTES` (256 MB) and the error names `editcap`
  so the capture can be sliced.

### Fixed (correctness)
- **`--require-pq-kex` accepted hosts with no ML-KEM.** The CI gate, exposed as
  the GitHub Action's `require-pq-kex` input, passed any post-quantum KEX,
  so a host offering only `sntrup761x25519-sha512@openssh.com` satisfied a gate
  teams read as FIPS readiness. sntrup761 is genuinely post-quantum but is not a
  NIST standard, so it satisfies neither CNSA 2.0 nor NIST IR 8547. The lenient
  behaviour is unchanged for back-compatibility; the new `--require-mlkem` flag
  on `scan`, `audit` and `pcap` demands FIPS 203 ML-KEM specifically.
- **Captured SSH flows separate the families too.** `PcapSSHFlow` gained
  `mlkem_kex_supported`, `mlkem_kex_algorithms` and `pq_kex_family`, matching the
  live prober, and `pcap --require-mlkem` gates on them.
- **The leaderboard no longer labels sntrup761 and ML-KEM identically.** Hosts
  are reported as **ML-KEM Ready** (FIPS 203) or *Post-Quantum, non-NIST*, with a
  Standard column. The renderer derives the family from the recorded algorithm
  names rather than a stored flag, so rows captured before the field existed are
  classified correctly instead of being mislabelled.

### Fixed (scoring accuracy)
- **Test fixtures are no longer scored as production debt.** Test suites, fixture
  corpora and documentation deliberately contain weak and expired cryptography,
  because that is what they exist to exercise. `codescan` already skipped `tests/`
  directories, but certificate and SSH-key discovery did not, so a repository that
  tests its own cryptography was penalised for its test vectors.
  `pyca/cryptography` scored **0/100 (F)** because 320 of its 331 findings were test
  vectors under `cryptography_vectors/`. Findings in test, fixture, example,
  benchmark and documentation paths now carry a `test_fixture` usage role with zero
  deduction, disclosed as a line in the Score Waterfall. `--include-test-paths`
  restores the old behaviour.

### Added (class rubrics)
- **`crypto-library` target type.** A project that *provides* primitives is not the
  same as one that *consumes* them. `pyca/cryptography` declares MD5 and SHA-1 OIDs
  so downstream callers can read legacy data, and RFC 5280 mandates SHA-1 for X.509
  key identifiers; grading that as migration debt produces a number nobody can act
  on. Implementation findings are inventoried while dependencies and configuration
  are still scored. Plain `library` is unchanged, so `curl` and `requests` continue
  to be graded on what they rely on.
- **`consensus-bound` target type** for public chains, where `secp256k1` and
  `RIPEMD-160` are network consensus rules rather than choices a single repository
  can change. Non-consensus cryptography in those repositories is still scored.
- **`--include-test-paths`** flag on `pqaudit audit`.

### Changed
- The leaderboard now groups projects by class and ranks **within** a class rather
  than pooling protocol implementations, libraries, applications and chains into one
  ranking, and excludes pqaudit's own self-audit from the ranked tables.
- `scripts/update_leaderboard.py` gained `--render-only` to rebuild the page from
  the existing dataset with no network access.

Net effect on the published leaderboard: `pyca/cryptography` 0/F to 88/B,
`anthropics/anthropic-sdk-python` 60/C to 85/B, `bitcoin/bitcoin` 62/C to 75/B.

### Fixed
- **SSH post-quantum KEX families are no longer conflated.** Any KEX name containing
  `mlkem`, `sntrup` or `kyber` was previously reported as the primitive
  `x25519mlkem768`. A server advertising only `sntrup761x25519-sha512@openssh.com`
  was therefore recorded as offering FIPS 203 ML-KEM and **passed the CNSA 2.0 gate**,
  which requires ML-KEM. Probes now distinguish `ml-kem`, `sntrup` and `kyber-draft`,
  expose `mlkem_kex_supported` / `mlkem_kex_algorithms` / `pq_kex_family`, and record
  the concrete advertised hybrid in the CBOM.
- **`usedforsecurity=False` zero-deduction is now driven by the confidence field.**
  The risk engine keyed on `confidence == "non_security"`, which no scanner ever
  emitted; the AST scanner emitted `"low"`. The documented behaviour worked only
  through a substring match on display text, so rewording a message would have
  silently restored full deductions. The AST scanner now emits `non_security`.
- **SHA-1 over a Git object header no longer costs score.** Git addresses objects by
  the SHA-1 of a `<type> <size>\0` header, which is a format requirement rather than
  a security control. Detection is evidence-based: the literal header must be present
  in the hashed expression or its enclosing function. A Git object store fixture
  scored 75/B before this change and 100/A after.

### Added
- **`eo-14412` policy pack**: US Executive Order 14412 (2026-06-22) accelerated federal
  migration, scheduled against NIST IR 8547 (HVA key establishment 2030-12-31,
  signatures 2031-12-31). Requires FIPS 203 ML-KEM on probed TLS and SSH endpoints.
- **`omb-m-26-15` policy pack**: OMB M-26-15 (2026-06-24), which operationalises
  EO 14412 and supersedes the 2022 inventory-only posture of M-23-02. Treats unknown
  cryptography as an inventory gap, since a complete inventory is a required element
  of the agency migration plan.
- CNSA 2.0 and EO 14412 now require ML-KEM specifically on live endpoints;
  `hyperscaler-2029` continues to accept any hybrid post-quantum key agreement.
- Aliases: `eo`, `14412`, `federal` to `eo-14412`; `m-26-15`, `omb-2026` to
  `omb-m-26-15`. Bare `omb` now resolves to `omb-m-26-15`; `m-23-02` still resolves
  to the superseded pack.
- 12 regression tests covering PQ KEX family separation, the CNSA 2.0 false pass,
  the non-security confidence contract and Git object ID detection.

### Changed
- Dataset link label on the leaderboard page no longer implies a second path.

## [1.0.2] - 2026-12-18

### GitHub Marketplace Compatibility
- **Shortened `action.yml` tagline (`<= 125` chars):** Trimmed the top-level `description` in `action.yml` from 137 characters to 107 characters to satisfy GitHub Marketplace's 125-character validation limit, and added an automated test guard in `tests/test_v20_portfolio_remediate_action.py`.

## [1.0.1] - 2026-12-18

### Bug Fixes & Scanner Precision
- **AI / Agentic scanner precision (`pqaudit/aiscan.py`):** Skips Python docstrings, comments, and minified JS/CSS bundles (`>400` chars/line) so real-world AI and protocol repositories incur zero false positives from inline documentation examples.

### Documentation, Visuals & Release Polish
- **PyPI & README visuals:** Embeds 3 custom dark-mode infographics (Architecture Overview, Scoring v2 Model, and AI & Agentic PQC Threat Surface) so the live PyPI project page and repository README display full visual architecture and scoring guides.
- **Documentation Site & GitHub Wiki:** Connects the live MkDocs Material documentation site (`https://techwithshadab.github.io/pqaudit/`) and multi-page GitHub Wiki (`https://github.com/techwithshadab/pqaudit/wiki`), updates PyPI project URLs, and refreshes the 11-repository OSS benchmark under Scoring v2.
- **Release workflow & Action tags:** Restricts `.github/workflows/release.yml` to semantic version tags (`v*.*.*`) so floating GitHub Action major tags (`@v1`) update cleanly without triggering duplicate PyPI uploads.

## [1.0.0] - 2026-12-18 (Initial Public Production Release)

Complete zero-dependency (Python 3.10+ standard library only) post-quantum cryptography auditing, scoring, policy gating, and remediation platform under **Apache License 2.0 (`Apache-2.0`)** with `NOTICE` and `CLA.md`.

### Core Discovery & Cryptographic Classification
- **65+ canonical classical and post-quantum rules** (`pqaudit/classify.py`, `pqaudit standards`, `docs/PQC_STANDARDS_LOG.md`): maps algorithms to NIST FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), FIPS 205 (`SLH-DSA`), NIST SP 800-208 (`LMS`/`XMSS`), NIST IR 8547 (2030/2035), and NSA CNSA 2.0, with fail-closed `Exposure.UNKNOWN` handling and `plaintext-transport` detection.
- **11-language static code + Python AST semantic analyzer** (`pqaudit/astscan.py`, `pqaudit/codescan.py`): handles Python import aliasing, multi-line calls, exact RSA key-size extraction (`<2048`-bit RSA escalated to `P0`), `usedforsecurity=False` non-security downgrading, audited `# pqaudit: ignore reason="..."` suppressions, plus JS/TS, Go, C/C++, Rust, C#/.NET, Java/Kotlin, Solidity, PHP, Ruby, and Swift.
- **Dependencies, lockfiles, SBOMs, and archives** (`pqaudit/filescan.py`, `pqaudit/sbom.py`, `pqaudit/archivescan.py`): scans 9 manifest ecosystems, 7 transitive lockfile formats (`uv.lock`, `poetry.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, `go.sum`), CycloneDX/SPDX SBOM-to-CBOM enrichment (`pqaudit enrich-sbom`), and `.jar`/`.war`/`.whl`/`.zip`/OCI `.tar` archives.
- **Cloud KMS, Kubernetes PKI, server/DB configs, keys, and certs** (`pqaudit/cloudscan.py`, `pqaudit/configs.py`, `pqaudit/filescan.py`): Terraform (AWS/GCP/Azure KMS, ACM, ALB, CloudFront), CloudFormation JSON/YAML, Kubernetes `cert-manager` & Envoy, Dockerfiles, 6 server/DB configs (OpenSSH, Nginx, Apache, Caddy, HAProxy, PostgreSQL), and pure-stdlib X.509 DER/ASN.1, OpenSSH, and PKCS#8 inspection.
- **AI & Agentic cryptographic threat scanner** (`pqaudit/aiscan.py`): inspects MCP transport configs (`mcp.json`, opt-in `--probe-mcp`), RAG/vector DB clients (Pinecone, Weaviate, Qdrant, Milvus, Chroma, pgvector), model weights/training pipelines (`.safetensors`, `.gguf`, checkpoints), and Non-Human Identities (static service-account keys and long-lived classical JWT/A2A signing).

### Network Probing, Fleet Discovery & Passive PCAP Inspection
- **Pure-stdlib live TLS 1.3 hybrid ML-KEM & STARTTLS prober** (`pqaudit/tls.py`): sends a FIPS 203 modulus-valid `X25519MLKEM768` ClientHello (works even on OpenSSL < 3.5), detects middlebox fragmentation drops, probes mail STARTTLS (`smtp://`, `imap://`, `pop3://`, `smtps://`, `imaps://`, `pop3s://`), and fingerprints CDNs/servers.
- **Pure-stdlib live SSHv2 `SSH_MSG_KEXINIT` prober** (`pqaudit/ssh.py`, `--ssh`): inspects hybrid PQC SSH KEX (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) with zero login attempts.
- **Fleet discovery & offline PCAP/PCAPNG analyzer** (`pqaudit/fleet.py`, `pqaudit/pcap.py`): bulk `--targets-file`, opt-in Certificate Transparency (`--discover-ct`), and zero-dep `pqaudit pcap` offline `.pcap`/`.pcapng` TLS and SSH handshake analysis.

### Scoring v2, Compliance Policies & Remediation
- **Multi-dimensional Scoring v2** (`pqaudit/risk.py`, `pqaudit/agility.py`): Readiness Score (`0-100 / A-F`, or `N/A (Unverified)` on 0-finding scans), Crypto-Agility Score (`0-100 / A-F`, or `N/A`), Audit Coverage (`unverified`/`partial`/`comprehensive`), PQC Maturity Level (`L0`-`L4`), confidence weighting (`usedforsecurity=False` -> `0` pts), usage-role separation (HNDL vs. signing vs. ephemeral auth), cryptanalytic qubit tiers (`T0`-`T4`), CARAF `data_tier` overrides, `--org-profile`, opt-in `--target-type`, exact **Score Waterfall**, and **What-If Highest-ROI Quick Wins Simulator**.
- **Built-in & custom compliance policies** (`pqaudit/policy.py`, `--policy`, `pqaudit policies`): `nist-ir-8547`, `cnsa-2.0`, `omb-m-23-02`, `eu-pqc`, `uk-ncsc`, `hyperscaler-2029`, plus custom `[policy]` `allow`/`warn`/`deny` rules in `pqaudit.toml`.
- **Guided config remediation** (`pqaudit/remediate.py`, `pqaudit remediate`): dry-run unified diffs (plus optional `--apply` with `.bak` backups) for Nginx, Caddy, Apache, HAProxy, OpenSSH, and PostgreSQL.

### Reporting, Portfolio Governance, CI/CD & MCP
- **Outputs & persona views** (`pqaudit/report.py`, `pqaudit/htmlreport.py`, `pqaudit/cbom.py`, `pqaudit/sarif.py`, `pqaudit/diff.py`): terminal, Markdown, versioned JSON, interactive dark-mode HTML with multi-filter search, CycloneDX 1.6 CBOM, SARIF 2.1.0, SVG badge (`--badge`), `--view developer|executive|auditor|agent`, and `pqaudit diff` burn-down & score/maturity deltas.
- **Org-wide portfolio aggregation** (`pqaudit/aggregate.py`, `pqaudit aggregate`): merges audit JSONs and CBOMs into an Executive HTML dashboard, consolidated CycloneDX 1.6 CBOM, repository leaderboard, and cross-repo burn-down trends.
- **Official reusable GitHub Action & MCP server** (`action.yml`, `pqaudit/mcp.py`, `.pre-commit-hooks.yaml`): one-line GitHub Action with PR summary comments and SARIF upload, pre-commit hook, and zero-dep JSON-RPC 2.0 MCP server (`pqaudit mcp`) for AI coding agents.
