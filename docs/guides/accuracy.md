# How accurate is source code scanning?

Two questions decide whether a scan is any use. Of the findings it gives you, how many are right? And of
the cryptography in your code, how much does it find? This page answers both for each language, with the
method and every single judgement published, so you can check them or disagree with them.

## Results

Measured on 23 December 2026 on 47 open-source projects that were not looked at while the rules were being
written. Each was scanned as it is, and every sampled line was judged once. Go, Java, JavaScript and TypeScript
were measured again, on other projects, after pqaudit learned to follow names from file to file.

<!-- accuracy-table -->
| Language | Findings that are right | Uses that are found | Judged | Projects |
|---|---|---|---|---|
| Python | **100%** (at least 94%) | **59%** (43% to 73%) | 60 of 127 findings, 80 of 790 lines | [keystone](https://github.com/openstack/keystone/tree/bd7019c1d0638e43773ceeb05b8e4455e0201bc5), [redash](https://github.com/getredash/redash/tree/4b6a2fad4c304960cc3a3c97d38184a86f6335fc), [superset](https://github.com/apache/superset/tree/734cd5c2a279d8f261f7942dfd9b8b47df6e223b), [electrum](https://github.com/spesmilo/electrum/tree/397b390ddacdd891c4f7a284ee15598bde53299e) |
| Java, first measurement | **100%** (at least 94%) | **94%** (75% to 99%) | 60 of 75 findings, 80 of 347 lines | [cassandra](https://github.com/apache/cassandra/tree/c2432d3e5ce6734d5fd0228838b1ee3db2dd5459), [gocd](https://github.com/gocd/gocd/tree/7ad9853d31b1b5673fcc93069fc5498b171c479e), [android](https://github.com/nextcloud/android/tree/fd400b9ad512cac391f1f053f724306ae0018339) |
| Java, second measurement | **100%** (at least 94%) | **92%** (80% to 97%) | 60 of 487 findings, 80 of 1064 lines | [activemq-artemis](https://github.com/apache/activemq-artemis/tree/6bcdb8cb7f279bb3836997149037fa4c3e830a5e), [openhab-addons](https://github.com/openhab/openhab-addons/tree/e262cc245a5973e1c624686321485a46df1006d2), [cloudstack](https://github.com/apache/cloudstack/tree/a0c44ff726da8cf4e6ce2a7f6f4ca98460c7cc36) |
| Kotlin | **100%** | **67%** | 14 of 14 findings, 42 of 42 lines | [android](https://github.com/nextcloud/android/tree/fd400b9ad512cac391f1f053f724306ae0018339), [element-x-android](https://github.com/element-hq/element-x-android/tree/608f229d28723c9d22af28c4be198c80e0c5e534) |
| Go, first measurement | **93%** (at least 84%) | **72%** (58% to 82%) | 60 of 177 findings, 80 of 466 lines | [hydra](https://github.com/ory/hydra/tree/4174065ffb052799890f7480f5360a877a67ffc1), [certificates](https://github.com/smallstep/certificates/tree/52027326192ee88258e036cc2d1add43583dabf1), [syncthing](https://github.com/syncthing/syncthing/tree/3875bc41607eb4843d7d95deb607ac5fe5d6efde) |
| Go, second measurement | **88%** (at least 78%) | **73%** (49% to 88%) | 60 of 521 findings, 80 of 3431 lines | [dex](https://github.com/dexidp/dex/tree/96c0312ef2c12ff37e3d864d0d99c29240285a42), [tempo](https://github.com/grafana/tempo/tree/80f7694d613566c6b776210cf6b0cc63b947602d), [oauth2-proxy](https://github.com/oauth2-proxy/oauth2-proxy/tree/b5f2ba9ef4e590d28caa256255647e1d438b49aa) |
| Go, third measurement | **100%** (at least 94%) | **84%** (68% to 93%) | 60 of 193 findings, 80 of 716 lines | [gitea](https://github.com/go-gitea/gitea/tree/3b7a21e21b776d86bd2bfc08e658919dbf1678b8), [cert-manager](https://github.com/cert-manager/cert-manager/tree/050c92e6c368ae667b395e60dd0c1e300dc01057), [image](https://github.com/containers/image/tree/df7e80d2d19872b61f352a8a182ec934dc0c2346) |
| C and C++ | **100%** (at least 94%) | **33%** (14% to 59%) | 60 of 177 findings, 80 of 9563 lines | [mosquitto](https://github.com/eclipse-mosquitto/mosquitto/tree/bc585281971cd97e7830655b57c2af93c8de4a03), [postgres](https://github.com/postgres/postgres/tree/929b6673b8d3c34da8935881a67776b5bad7a634), [strongswan](https://github.com/strongswan/strongswan/tree/b969ce45d05c2905fa0d2fd53f0dead351dc72f7) |
| JavaScript and TypeScript, first measurement | **100%** | **92%** | 49 of 49 findings, 51 of 51 lines | [parse-server](https://github.com/parse-community/parse-server/tree/cc2b6620940c0b3ea9d0e736504328a41d6ee60e), [nodemailer](https://github.com/nodemailer/nodemailer/tree/e3d5bc3cb569d282f94fb726d456866928c5515e), [outline](https://github.com/outline/outline/tree/f13e4e0d8ce420e96b98c559d3a0703ee4b212c2) |
| JavaScript and TypeScript, second measurement | **100%** (at least 94%) | **92%** (75% to 98%) | 60 of 179 findings, 80 of 646 lines | [documenso](https://github.com/documenso/documenso/tree/1af80278910157ec04783552cfeafd2ce017fbad), [novu](https://github.com/novuhq/novu/tree/719fa7d9863f7001547cf8709b6fa1add7ea8dc7), [ente](https://github.com/ente-io/ente/tree/43aa0fbfb288b05a1a75913da1d1bf3b59aa32d8) |
| Rust | **100%** (at least 94%) | **87%** (54% to 98%) | 60 of 298 findings, 80 of 3496 lines | [warpgate](https://github.com/warp-tech/warpgate/tree/cf3c1a27f487422a37aae3dd457866afe93e1064), [libsignal](https://github.com/signalapp/libsignal/tree/8e12b1526f34313ca1d5a59dcea355e47caecde8) |
| C#, first measurement | **53%** (at least 41%) | **81%** (62% to 92%) | 60 of 274 findings, 80 of 456 lines | [openiddict-core](https://github.com/openiddict/openiddict-core/tree/8293c428d1e1b193148fc8ced297ff318f4025d6), [OrchardCore](https://github.com/OrchardCMS/OrchardCore/tree/fc6fa3a62d46940ae08953dbfca77bf4a3173b9f), [NuGet.Client](https://github.com/NuGet/NuGet.Client/tree/b9583fa8e2a75ef624c8a351c0e6057012ef7b03) |
| C#, second measurement | **100%** | **76%** (63% to 86%) | 54 of 54 findings, 80 of 169 lines | [Jackett](https://github.com/Jackett/Jackett/tree/caea8b85d1e9611e343c33d716a27f28c52d43a4), [Umbraco-CMS](https://github.com/umbraco/Umbraco-CMS/tree/0955e6aeb2116682cfcb36e7fab36b46187568c2), [PowerShell](https://github.com/PowerShell/PowerShell/tree/6460b241f9291c850a0df92000b3544191739748), [passwordless-server](https://github.com/bitwarden/passwordless-server/tree/205cfe88595201d698fa211dbbe6ef40536827fd) |
| PHP | **100%** (at least 94%) | **96%** (92% to 98%) | 60 of 221 findings, 80 of 136 lines | [phpmyadmin](https://github.com/phpmyadmin/phpmyadmin/tree/53136fd2bbd7cdab208b3e82d3395ffc66fd5808), [PrestaShop](https://github.com/PrestaShop/PrestaShop/tree/54f582e563d9674cee6b69bdac28c3a02edc50a0), [glpi](https://github.com/glpi-project/glpi/tree/994a96c3f18a8ddc7d76f5b4e55617e4481c49fe) |
| Ruby | **95%** (at least 86%) | **90%** (76% to 96%) | 60 of 81 findings, 80 of 180 lines | [redmine](https://github.com/redmine/redmine/tree/9129d190eb11d5b85a408b62769c0ae66da70dc1), [chef](https://github.com/chef/chef/tree/07e937e2f8a4c190e2f094cda4e519bca6f76d71), [rubygems](https://github.com/rubygems/rubygems/tree/f4e6711304f384e13b0b2342d29d078c37e643eb) |
| Swift | **100%** (at least 94%) | **92%** (74% to 98%) | 60 of 67 findings, 80 of 249 lines | [apple-browsers](https://github.com/duckduckgo/apple-browsers/tree/dd755145c810f6f6333da55a68266a4705c28011), [iOS](https://github.com/home-assistant/iOS/tree/48de044791f5dbe06bb99f4fbf601603c0b7e451), [ios](https://github.com/nextcloud/ios/tree/77810c0fcedf602ddbcfcf5f2a4a45c57bf243b7) |
<!-- /accuracy-table -->

Ranges in brackets are 95% confidence ranges. Without one, everything there was to judge was judged.

What the numbers say:

- **When pqaudit reports something in code, it is nearly always there.**
- **It does not find everything.** How much it misses depends on the language and, more than that, on how a
  project calls its cryptography. A clean result means "nothing recognised", never "nothing there".
- **C and C++ are the weakest and the least certain.** Large C projects name algorithms on thousands of lines
  that use nothing. Three misses in the 80 lines judged stand for a great many when scaled up, so the range is
  wide. The three were a wolfSSL constant, a TPM library, and Java called from C.
- **Python finds about six in ten.** Six of the nine misses were in Electrum, which signs through a class of its
  own, `ECPrivkey(...).ecdsa_sign(...)`. pqaudit reports the library call inside that class and not each place
  that uses it.
- **C# failed its first measurement.** 28 of 60 findings were patterns such as `"RS256" or "RS384" =>`, which
  ask about an algorithm and do not use one. That was fixed, and C# was measured again on four other
  projects. Both results are in the table, because the first is what an unseen project got that day.
- **Go was measured three times.** Most of the second sample is library code, because one project keeps its
  dependencies in `vendor/`. Seven of 60 findings there were wrong: a library naming its own algorithms, and code
  that asks which curve it has. That was fixed, and the third measurement is on other projects again.
- **Following names between files adds findings and keeps them right.** On the nine projects of the second
  measurement, that step and the rules that came with it added 47 findings, and all 47 are right. The share found
  is no higher for Java and TypeScript than the first time. It was over nine in ten, and these are other projects.
- **Kotlin was not measured again.** Three of its seven misses were enum constants, which are found now, so the
  figure is likely too low.
- **Solidity was not measured.** The rules cover `ecrecover`, the hash built-ins and OpenZeppelin's signature
  helpers, and there was too little to sample.

The rules were improved after the measurement, using what it showed. The figures were not recalculated for
that: a tool cannot be scored on examples it has since been corrected on.

## How it was measured

1. **Pick projects nobody had looked at.** The rules were written from each library's documentation and tried
   out on other projects. The measured ones were fetched afterwards.
2. **Judge a random sample of findings.** Up to 60 per language, each marked right or wrong from the line
   itself, and from the code around it where the line did not settle it. That gives the share of findings that are right.
3. **Judge a random sample of silence.** Every line of code that names an algorithm and was *not* reported is
   a candidate, for example any line with `rsa`, `sha1` or `aes` in it. Up to 80 per language were read and
   marked as a miss or as nothing to report. That gives the share of uses that are found.
4. **Scale the samples up** to all findings and all candidate lines in those projects.

**What counts as a use:** code that uses an algorithm or chooses one. Code that asks about one does not
count, such as a comparison, a `case`, or a map keyed by algorithm. Neither does a type name, a definition,
or a call to the project's own helper when the helper itself is reported. A list of TLS cipher suites is one
setting, so each part of it counts once per file.

### What this does not tell you

- **It is not an independent score.** Some lines could be judged differently. That is why
  [every judgement is published](https://github.com/techwithshadab/pqaudit/blob/main/docs/reports/accuracy-2026-12.json)
  with its file, line and commit. Four Go findings were first marked right and later changed to wrong, because
  they broke the definition above; the file says which.
- **A use on a line that names no algorithm is not counted as missed**, because nothing would have put that
  line in the sample. The real share found is therefore somewhat lower than the table says.
- **The projects are well-known open source.** Yours may call its libraries in other ways.
- **A few projects carry most of the weight in some languages.** The ranges cover the luck of the sample, not
  the choice of projects.

## Check it yourself

An independent score is worth more than this one. pqaudit has an adapter for
[groundtruth-pqc](https://github.com/staraysiv/groundtruth-pqc), a separate benchmark of hand-labelled
programs: [`scripts/groundtruth_adapter.py`](https://github.com/techwithshadab/pqaudit/blob/main/scripts/groundtruth_adapter.py).
Its answer key was not used to write or tune any rule here, and its test programs are not in this repository.

To see where your own code is missed, compare a scan with a plain search:

```bash
pqaudit audit --no-env --path . --format json --output found.json
grep -rniE 'rsa|ecdsa|ed25519|sha1|md5|aes|hmac' --include='*.go' .
```

If something is missed or wrong, [open an issue](https://github.com/techwithshadab/pqaudit/issues) with the
line and the library. That is the most useful bug report this project can get.

## The TLS probe

The numbers above are about source code. The probe is checked against a published
[TLS scanner lab](https://github.com/securagenai/pqc-tls-benchmark-dataset)
([paper](https://arxiv.org/abs/2612.05462)): 16 servers whose key exchange is known, among them the ones
scanners get wrong, such as hybrid that is supported but not preferred, and pure ML-KEM.

The lab asks 144 questions about them. pqaudit answers 59, and all 59 are right. The other 85 it leaves open,
because a probe does not show them: which other groups a server knows once it has picked one, for example, or
what a particular browser would get. CI runs the lab again when the probe changes, and fails on a wrong answer
or on fewer than 59 right ones.

This is a self-check with the lab's own tools, for this version of pqaudit. It is not a certification and not
part of the lab's published results.

## What keeps it from getting worse

`tests/detection` holds small programs in 12 languages with a label on every line that must be reported.
CI fails if one labelled use is no longer found, or if one unlabelled line is reported:

```bash
python scripts/measure_detection.py
```

Those programs were written together with the rules, so a perfect score there is expected. It shows that
nothing got worse, not how good detection is on your code.
