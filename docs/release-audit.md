# What the Linux SDK tests established

**Use this build for local evaluation only.** The pre-release noisetun engine
still lacks an external security audit. See [dependency risks](dependencies.md)
and the [advisory review](advisories.md).

These results cover commit `f8fe871` on Linux x86_64 with glibc 2.41.
The GCC Release archive had the same SHA-256 with testing enabled and disabled.

```text
d015b9d74928520ad7ad9ead47ded3d90426e3ad73aa2699550e08e4a78f415a
```

| Check | Result | What ran |
| --- | --- | --- |
| GCC 14.2.0 and Clang 19.1.7 | Pass | 251 tests per compiler and build type, Debug and Release. Both GCC builds passed after registering a missing test source in the testing-disabled check. |
| Relocated SDK | Pass | Five configurations, 40 C17/C++20 consumer runs. Checks covered hashes, producer paths, linker maps and independent peer receipts. |
| Portability | Pass | Four native builds and one ASan/UBSan build, 100 tests each. The same common objects linked with Linux and test backends. |
| Sanitizers | Pass within scope | 227 ASan/UBSan tests and 27 selected TSan tests. See the wider TSan result below. |
| Network integration | Pass | Independent IPv4/IPv6, MTU, DNS and TLS tests. |
| Offline guest | Pass | 76 initial cases. Final verification repeated all 22 observation controls, 5 protected cases and 22 transitions in both builds, 98 cases total. |
| Two-hour workload | Pass on second run | 7,302.946 host seconds, 121 checkpoints. Six replays passed. The validator rejected 22 controls, including a shorter run. |
| Performance | Pass | 22 scheduled runs with no retries. The small-pool build remains experimental. |
| Live VPN | Pass for one request | The Release client verified TLS, received HTTP 200 from ip.me and matched the independent client's exit IPv4. This does not qualify other deployments. |
| Integration and branch reviews | Pass for local use | Independent review found no critical or high-priority issue. |
| External engine audit | Unverified | Required before production use. |
| Production readiness | Fail | Local tests cannot close the external audit requirement. |
| [dyne.org/musl SDK](https://dyne.org/musl), fully static executables and other platforms | Unverified | This historical review did not cover cross-builds, Windows, Apple platforms, Android, ARM64 or other ABIs. See [current build coverage](sdk.md#supported-builds). |

## Failures and remaining risks

- The first two-hour run sampled a retired UDP flow too early at four
  checkpoints. The owner can wait 250 ms before reclaiming it. A regression
  reproduced the 100 ms race. The second run waited a fixed 500 ms at every
  checkpoint and kept all original thresholds. A deliberately held reference
  still failed the check.
- The wider TSan run passed 64 of 69 cases and reported five upstream lock
  ordering issues. An isolated resolver count assertion did not recur in
  62 repeats. Both remain recorded. See [limits](limits.md).
- A permanent outer socket failure can leave a receive waiting. Monitor
  `wgc_status` and cancel pending work explicitly. See [shutdown](api.md#opening-monitoring-and-closing).

## If a dependency changes

Review upstream support and published advisories against the exact compiled
configuration. Keep affected features disabled until reviewed fixes pass
regression tests. Report security issues through the upstream private channel
with sanitized evidence. Recheck licenses, rebuild and [repeat the release
checks](release.md) for the new artifacts. Never carry a passing result
over to a different binary.
