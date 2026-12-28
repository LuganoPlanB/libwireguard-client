# Published advisory and configuration review

Reviewed 2026-12-28 for the locked Linux x86_64 build. This is a defensive
dependency and integration suitability review using published records and
ordinary functional checks. It is not vulnerability discovery, cryptanalysis,
a cryptographic audit or third-party certification. The dependency pins and
upstream cryptographic sources remain unchanged.

The source versions in `deps.lock` and their compiled configuration are
different questions. An affected upstream release is not repaired by omitting
one component. An omitted or disabled path can exclude the published
prerequisite in this build; enabling it reopens the advisory and its tests.
Neither a keyword search nor passing local tests proves an absence of other
vulnerabilities. The external engine/security-audit and production-readiness
gates remain open.

## Maintained inputs

Fresh upstream metadata reports noisetun `main` identical to the locked
`ce8beedaca9533f500501e3037c7e74c171f74bb` revision. Its current
[README](https://github.com/runetale/noisetun/blob/main/README.md) continues to
describe a pre-release implementation without a security audit. Its
[security policy](https://github.com/runetale/noisetun/blob/main/SECURITY.md)
supports fixes on `main` only. This observation is dated; an immutable pin does
not acquire later fixes automatically. Independent review of this integration
is separate from an external audit of the engine.

The [official libsodium release page](https://github.com/jedisct1/libsodium/releases/tag/1.0.23-RELEASE)
still identifies 1.0.23 as the current point release. Its published archive
SHA-256 matches the lock. The maintainer states that this release incorporates
earlier stable changes. [CVE-2025-69277](https://github.com/CVEProject/cvelistV5/blob/main/cves/2025/69xxx/CVE-2025-69277.json)
remains part of the review inventory. Its Git-based affected range cannot be
mapped to this release by a simple ancestor test across divergent branches;
no independent cryptographic backport audit is claimed. Upstream point-release
statements and the unchanged upstream functional suite are retained as bounded
evidence. The four 2026 keyword matches concern other products, including
bindings, applications or alternative implementations; those products are not
in the bundled archive.

An all-years libsodium keyword query returned ten records. Additional older
matches concern WAL-G, a Nim HTTP-authentication package, Game Networking
Sockets, Perl bindings or Parsec Cloud; these applications/bindings are not in
this SDK. Their use of a library name is not evidence that the native library
itself, at the selected point release, shares the reported issue. Conversely,
this keyword inventory cannot replace a full dependency security assessment.

## lwIP 2.2.1: upstream affectedness and this build

The refresh used official CVEProject CNA records. A 2026 `lwIP` keyword query
returned sixteen records, including downstream forks and other WireGuard
implementations. This is a focused published inventory, not an exhaustive
security assessment. Direct web reads of several official endpoints failed;
the official records were read through the GitHub connector, with immutable
record identities retained in the local qualification evidence.

| Published record | Exact configuration disposition |
| --- | --- |
| [CVE-2026-147166](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/147xxx/CVE-2026-147166.json), TCP out-of-order receive-window handling | The upstream version is affected. The published prerequisite requires out-of-order queuing. This build has `TCP_QUEUE_OOSEQ=0`, which omits that path and drops out-of-order data for retransmission. This is a configuration exclusion, not an upstream fix or a general TCP-security claim. Keep the independent review gate and qualify loss/reordering behavior at the exact setting. |
| [CVE-2026-133944](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/133xxx/CVE-2026-133944.json), upstream DNS name comparison | The upstream version is affected. `LWIP_DNS=0` and the explicit source list exclude the upstream resolver. The bounded first-party resolver uses inner datagrams and retains its separate parser, cancellation and integration tests. Enabling upstream DNS is blocked pending reviewed remediation. |
| [CVE-2026-8836](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/8xxx/CVE-2026-8836.json) and [CVE-2026-119053](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/119xxx/CVE-2026-119053.json), SNMP | `LWIP_SNMP=0`; SNMP application sources and objects are absent. |
| [CVE-2026-87121](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/87xxx/CVE-2026-87121.json) and [CVE-2026-148995](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/148xxx/CVE-2026-148995.json), MQTT | MQTT application sources and objects are absent. |
| [CVE-2026-15340](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/15xxx/CVE-2026-15340.json), SMTP; [CVE-2026-112062](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/112xxx/CVE-2026-112062.json), mDNS | SMTP sources are absent; mDNS is disabled and its sources are absent. |
| [CVE-2026-147165](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/147xxx/CVE-2026-147165.json), DHCP renewal; [CVE-2026-91018](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/91xxx/CVE-2026-91018.json), 6LoWPAN | DHCP/ARP and 6LoWPAN source paths are absent. Addresses are provisioned statically on the raw IP interface. |
| CVE-2026-74222, CVE-2026-125413, CVE-2026-45160 and CVE-2026-113783 | Published affected products are U-Boot, Apache Mynewt or ESP-IDF integrations. Those fork/application layers are not bundled; host sockets, DHCP server and SNTP paths are not enabled. Their records remain in the evidence inventory rather than being presented as fixes to this pin. |
| CVE-2026-133201 and CVE-2026-133413 | These records concern the separate `smartalock/wireguard-lwip` implementation. It is not selected by this library, which uses noisetun with the locked sodium backend. No analysis of those implementations is performed here. |

The production compile database, explicit source/object inventory, port
configuration and archive imports are the build evidence for these exclusions.
The SDK retains the port configuration in its patch material. The raw stack
still processes untrusted authenticated peer traffic; exclusion of these
published paths is not a claim that the remaining stack is audited or safe
against every possible input. Keep all dependency update and independent
security-review requirements in [dependencies.md](dependencies.md).

A broader all-years keyword query returned twenty-one records in total. The
five older matches were also checked. CVE-2014-4883 concerns the disabled
upstream DNS path and describes lwIP 1.4.1 and earlier. CVE-2020-22284 concerns
the excluded 6LoWPAN/ZEP interface. CVE-2024-7490 concerns Microchip's Advanced
Software Framework DHCP server; CVE-2016-10652 concerns the unrelated
`prebuild-lwip` Node module. Neither integration is bundled.

For CVE-2020-22283, ICMPv6 is a compiled component, so module exclusion is not
used as its disposition. The
[Debian security tracker](https://security-tracker.debian.org/tracker/CVE-2020-22283)
identifies fixed upstream history. Both referenced master fixes
`489405839ae0fea8b99c4896f632eb688dc8a19a` and
`488d4ad2460c3b41bef69724cad89c28a905eda9` are ancestors of the locked lwIP
revision, verified through immutable commit metadata. This establishes presence
of those published fixes, not a broader ICMPv6 security assessment.

## Optional TLS application dependency

OpenSSL is absent from the core archive. The optional TLS example and local
qualification host currently use OpenSSL 3.5.10. The
[official 3.5 vulnerability list](https://openssl-library.org/news/vulnerabilities-3.5/index.html)
contains later 3.5.11 fixes, including December 22 entries with prerequisites
outside this example's ordinary TLS and strict verification configuration.
The example has no DTLS or permissive certificate-error callback: the published
prerequisites of CVE-2026-95690 and CVE-2026-120664 are absent. This is a
bounded configuration observation, not a complete OpenSSL advisory assessment
or a supported production TLS distribution. The embedding application must
maintain and qualify its TLS library and trust inputs separately; no package
upgrade or external credential access was performed for this review.
