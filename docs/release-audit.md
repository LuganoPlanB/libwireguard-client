# Local candidate qualification ledger

This ledger separates local functional qualification from production readiness.
The source revision, complete dirty diff digest, exact command results and
artifact hashes belong to the retained candidate evidence manifest. The ordinary
GCC Release and testing-OFF archive is SHA-256
`d015b9d74928520ad7ad9ead47ded3d90426e3ad73aa2699550e08e4a78f415a`.
This is an experimental local SDK, with no external deployment or publication.

The table is updated only from completed artifact-bound checks. `UNVERIFIED`
never means a passing gate. The completed local gates retain their exact
artifact and execution identities in the qualification evidence. The first
fresh 7200-second attempt failed its exact live allocation/descriptor gate:
four of 121 checkpoints sampled a retired control datagram before the next
owner pass. Its failed report remains retained. A deterministic regression
reproduces the 100ms race and verifies a fixed 500ms settlement interval against
the measured 250ms owner cadence, including a held-reference negative control.
The test consumer uses that fixed interval at every checkpoint, with all
workloads, sample counts and validator thresholds unchanged. A new complete
7200-second execution passed; the earlier attempt is not reclassified.

| Target or gate | Status | Scope and limit |
| --- | --- | --- |
| Linux x86_64, glibc 2.41, GCC 14.2.0 Debug/Release | PASS | Fresh native coverage: 251 tests per build including the new retirement and actual-soak replay gates. Initial OFF source-classification failures were corrected and the affected test passed in both builds; the 249 other passing cases and failure history are retained. Zero current failure/skip. |
| Linux x86_64, glibc 2.41, Clang 19.1.7 Debug/Release | PASS | Fresh clean native coverage: 251 tests per build including the new regression and actual-soak replay, zero failure/skip; no other ABI is implied. |
| C17/C++20 relocated SDK and OFF builds | PASS | Five ordinary configurations exercise 40 independent peer consumers. Exact installed hash inventories exclude only their own manifest; producer archives, metadata, binaries and linker maps are inspected for producer paths. |
| Portability and fake/Linux common-object checks | PASS | Four fresh native matrices and one ASan/UBSan matrix: 100 tests each. Private-header isolation and OFF compilation also pass. |
| ASan/UBSan and bounded TSan diagnostic selections | PASS | Fresh executed coverage: 227 and 27 tests respectively, including retirement and actual-soak replay, zero failure/skip. These are bounded diagnostics, not instrumented SDK support or a claim that every possible TSan selection passes. |
| Independent peer, IPv4/IPv6, MTU, DNS and TLS integration | PASS | Included in the fresh native selections, with independent peer receipts. The peer implementation is separate from the client. |
| Offline guest egress and transition controls | PASS | Fresh coverage 22, protected use 5 per Debug/Release, and transition matrix 22 per Debug/Release: 76 cases, zero failure/skip. Guest-only capture and independent negative controls pass; host state remains unchanged. |
| Fresh continuous 7200-second soak | PASS | New complete execution uses the exact GCC Release archive above: 7302.946 host seconds, all 121 resource checkpoints retained, zero failure/skip. Host replay rejects 22 negative controls including a real shorter proof, and all six current native/diagnostic replay gates pass. First failed attempt remains retained. |
| Fresh controlled resource/performance comparison | PASS | All 22 scheduled runs pass, with checker and mutation regressions successful and no measurement retry. The normal and static-C++ profiles use the exact Release archive above; the small-pool profile remains experimental. |
| External engine/security audit | UNVERIFIED | Release blocking. Upstream noisetun remains pre-release and unaudited. Local review is not third-party certification. |
| Independent integration/security review | PASS | Supervising reviewer assessed the frozen runtime and exact Release archive independently. Scoped local evaluation only; residual concurrency and maintenance limits remain, and the external engine assessment is separate. The retained evidence manifest binds the review. |
| Independent terminal whole-branch review | UNVERIFIED | Separate reviewer gate after the completed candidate evidence is submitted; a writer's self-review cannot accept it. |
| Production readiness | FAIL | Withheld while required external assurance or release evidence is missing. Passing local gates cannot override this. |
| musl / fully static system runtime | UNVERIFIED | Optional Linux compatibility check, not a supported target claim. |
| External VPN/provider or deployment peer | UNVERIFIED | No private profile or external peer access was used; local independent-peer evidence does not qualify a real deployment. |
| Windows, Apple platforms, Android, ARM64 and other ABIs | UNVERIFIED | Unsupported in this phase; require native backend, packaging, peer and leakage qualification. |

The earlier expanded TSan invocation passed 64 of 69 cases and retained five
upstream lock-order diagnostics. It is not a passing gate; keep its scoped
lifecycle argument and upstream disposition requirement in [limits.md](limits.md).
An earlier isolated resolver totals assertion also remains in the historical
evidence despite 62 unsuccessful reproduction attempts. Neither observation is
erased by the fresh passing selections or the independent local review.

## Deployment and operating limits

Provision keys, the numeric peer endpoint, inner addresses, resolver and explicit
prefix policy offline through `wgc_config`. The application owns credential
storage and may wipe its input copies after open returns. Do not retain real
profiles, keys or application payloads in diagnostics. There is one live tunnel
per process and no host fallback, host resolver or automatic roaming. Recheck
every new logical destination through the public transport API.

The peer can observe inner traffic; use end-to-end TLS with local trust and
hostname verification. Linking the archive does not confine unrelated sockets,
plugins, subprocesses or libraries in the embedding application. Inventory and
adapt those paths before claiming application-wide coverage. See
[integration.md](integration.md) and [verification.md](verification.md).

Rotate keys or change the peer by canceling and settling application operations,
closing the old tunnel, releasing retained handles, then opening a newly
provisioned configuration. There is no in-place key mutation or implicit direct
retry. Preserve the documented cross-generation UDP freshness limit and the
application's own replay/order requirements. See [api.md](api.md).

## Update and incident response

Before each release, refresh upstream supported branches, published advisories,
exact source revisions and compiled configuration. A version match and a
configuration exclusion must be recorded separately, as in
[advisories.md](advisories.md). Any newly reachable unresolved issue blocks
release. Do not enable excluded components or move hashes merely to make a
build pass.

The maintainers own triage and dependency updates. Preserve sanitized functional
evidence, assess the actual shipped configuration, and follow the upstream
private reporting policy where appropriate. This checklist does not send any
report or upload. A reviewed update must recheck licenses/notices and rebuild
the static closure, followed by ABI, lifecycle, interoperability, egress,
resilience, sanitizer and package gates. Replace the artifact ledger after a
material change; old archive or stress hashes cannot qualify a new binary.

Keep production readiness withheld until the independent and external gates
have explicit evidence and acceptance. The current local reports establish
only their executed scope, not complete security, a third-party audit or a
guarantee for arbitrary host applications and networks.
