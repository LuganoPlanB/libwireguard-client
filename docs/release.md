# Local artifact and release checklist

Local SDK packaging is available. Production readiness remains withheld.
See the [candidate qualification ledger](release-audit.md) and the
[published advisory/configuration review](advisories.md) for current scope.
Preserve the following candidate-bound evidence before considering delivery:

- Record source HEAD, the complete dirty diff digest, dependency lock, compiler,
  libc, configuration and installed `SHA256SUMS`; inspect intended changed paths.
- Run Debug and Release native suites and the standalone portability suite,
  including testing-OFF compilation, cancellation, deadline and denial cases.
  Confirm the archive contains no test backend or autonomous transport.
- Run relocated `distribution` consumers, independent interoperability, egress,
  resilience and stress gates against the exact artifact. Preserve commands,
  counts, elapsed times, failure diagnostics and independent peer receipts.
- Refresh advisories and upstream support/deltas; obtain independent security
  review covering engine suitability, lifetime patches, key lifetime, adapters,
  policy, resolver and application integration. Resolve every release-blocking
  finding in `dependencies.md` with reviewed remediation and regressions.
- Check artifacts for embedded credentials; retain only synthetic test data and
  sanitized receipts. Review provisioning and close/reopen key rotation in the
  application. Linking alone cannot confine an application's other sockets.
- Complete independent terminal review of the whole branch and match all
  reports to the final artifact hashes. Keep per-target pass/fail/unverified
  status; missing required evidence withholds readiness.

Current open dependency findings and review limits are authoritative in
`dependencies.md`. Packaging, local peer echo and synthetic egress evidence do
not resolve them. No production release, external server access or publication
is authorized by this checklist. Future ports follow `porting.md`; update and
vulnerability response follow the dependency update procedure.
