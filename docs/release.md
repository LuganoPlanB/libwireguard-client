# Before shipping an SDK

**Production release is blocked.** Check [the latest results](release-audit.md)
and [dependency risks](dependencies.md) before choosing a build.

## Automated prereleases

The `Linux gate` check runs on PRs, merge queues and pushes to main. It
requires the native tests, all four static builds and the combined archive.
Select this check in the branch rules for main to enforce it before merge.

CI uses a local WireGuard peer and TLS fixtures. It needs no VPN profile.
It runs the egress parser tests and leaves the QEMU guest tests out.
To repeat the checks locally, set `WGC_INPUT_DIR` to an empty directory
outside the checkout. Run `bash ci/inputs.sh`, then
`bash ci/test.sh /absolute/scratch/checks` with that variable exported.

After a successful main run, GitHub publishes one experimental
`libwireguard-client-VERSION-linux.tar.xz`. The first tag is `v0.1.0`.
Later tags use conventional commits with a patch bump for other changes.
The [musl SDK guide](sdk.md#linux-musl-archive) explains the layout.

## Production checklist

1. Record the commit, any local diff and its hash, dependency lock, compiler,
   libc and configuration. Keep each target and build type in its own prefix.
2. Run Debug, Release, portability and testing-disabled builds. Check
   cancellation, deadlines and denied routes with both backends. Inspect
   the production archive for test symbols and unexpected network calls.
3. [Move the SDK and test consumers](sdk.md#test-a-relocated-sdk). Verify
   `SHA256SUMS`, licenses and the SBOM. Scan artifacts for credentials.
4. Test the exact binaries against an [independent peer](peer.md). Repeat
   [egress](verification.md) and [stress tests](limits.md). Keep commands,
   counts, elapsed times, sanitized receipts and failures with artifact hashes.
5. Refresh [advisories](advisories.md). Review engine patches, key lifetime,
   platform code, routing, DNS and app integration. Check provisioning and
   rotation by closing and reopening. Resolve release blockers and obtain
   independent security and whole-branch reviews.
6. Mark each target pass, fail or unverified. Missing evidence blocks release.
   Keep credentials and payloads out of reports.

See [porting](porting.md) before adding another target.
