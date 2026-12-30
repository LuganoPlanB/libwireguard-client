# Before shipping an SDK

**Production release is blocked.** Check [the latest results](release-audit.md)
and [dependency risks](dependencies.md) before choosing a build.

## Automated prereleases

The `Linux gate` check runs on PRs, merge queues and pushes to main. It
requires the native Linux tests, all four static Linux builds, the native
`Windows x64` job and verification of both release archives. A failed, skipped
or cancelled dependency fails the gate. The Windows job runs contract,
independent-peer, traffic and relocated-package checks in the VS 2026 image;
Yoga resource and independent observer qualifications remain separate.
Select this check in the branch rules for main to enforce it before merge.

CI uses a local WireGuard peer and TLS fixtures. It needs no VPN profile.
It runs the egress parser tests and leaves the QEMU guest tests out.
To repeat the checks locally, set `WGC_INPUT_DIR` to an empty directory
outside the checkout. Run `bash ci/inputs.sh`, then
`bash ci/test.sh /absolute/scratch/checks` with that variable exported.

The read-only `prepare` job chooses the version once. The first is `0.1.0`;
later versions use conventional commits with a patch bump for other changes.
All jobs consume that same output. After a successful main push, the single
`release` job can publish one experimental prerelease with two assets:

- `libwireguard-client-VERSION-linux.tar.xz`, containing the
  [four static client builds](sdk.md#dyneorgmusl-sdk) and their source.
- `libwireguard-client-VERSION-windows-x64.zip`, the qualified Release `/MT`
  [Windows SDK](sdk.md#windows-x64-sdk), including matching source and notices.

The `prepare` job resolves the [latest dyne.org/musl SDK release](https://github.com/dyne/musl/releases/latest)
once. All four builds use that tag through [dyne/musl-action](https://github.com/dyne/musl-action).
The Linux archive records the tag in `build.txt`. See the
[dyne.org/musl SDK](https://dyne.org/musl) for toolchain details and the
[rebuild instructions](maintenance.md#rebuild-from-the-client-archive) for matching a specific release.

`ci/release.py verify` reads both archives without extracting them. It rejects
unsafe paths, links, duplicate members, incomplete checksum inventories,
incorrect locked input bytes, stale versions/SBOM/notices and source bytes that
differ from the exact candidate Git tree. It also checks the Windows artifact's
candidate, zip name, size and digest and Linux's recorded source commit. The
gate retains `release.json` with the candidate, tree, version and both asset
digests. The publisher repeats verification after downloading that bundle.
These are content and provenance checks on the trusted build jobs, not an
independent proof of how every compiled object was produced or a signature.

Only `release` has repository write permission, and it requires a successful
aggregate gate on a main push. The publisher rechecks current main, the tag,
release identity and remote asset digests before each write. It creates an owned
draft prerelease, uploads each missing asset without replacement, verifies both
remote hashes, then publishes that draft. A superseded main exits without
further writes. PRs and merge groups have no publication path. No local test or
dry run contacts GitHub; hosted candidate results remain unverified until observed.

Main and version targets come from the exact `refs/heads/main` and
`refs/tags/vVERSION` objects, never ambiguous short names. Full SHA lookups
validate each commit; annotated version tags may traverse at most eight validated
tag objects. Unsupported types, cycles and conflicting identities are refused.
The publisher pins the positive release ID returned by creation immediately and
pins each upload's returned asset ID. After a successful write, GitHub's release
list or tag may take time to reflect it. If the draft, uploaded asset or
publication is missing, the publisher repeats only the reads after 1, 2, 4 and
8 seconds. Each read checks main, the exact version tag and all release pages.
An identity conflict or API error stops the operation. If the write is still
missing after the last read, inspect the draft before rerunning. The publisher
never repeats a create, upload or publication call to compensate for a stale read.

## Local verification and recovery

Use Python 3.11 or later and Git. With matching artifacts in one directory:

```sh
python3 ci/release.py verify --repository /path/to/candidate-repository \
  --candidate FULL_SHA --version 0.1.0 --artifacts /path/to/dist \
  --output /path/to/dist/release.json
python3 ci/release.py publish --repository /path/to/candidate-repository \
  --candidate FULL_SHA --version 0.1.0 --artifacts /path/to/dist \
  --manifest /path/to/dist/release.json --event push --ref refs/heads/main \
  --gate success --state /path/to/local-state.json
python3 tests/ci/release.Tests.py
```

The directory contains only the two expected `.tar.xz`/`.zip` files plus
`windows.json` from the native runner. The local state describes observed state,
for example `{"schema":1,"main":"FULL_SHA","tag":null,"release":null}`.
`--state` prints the planned actions and never calls `gh`; it cannot be combined
with `--execute`. Tests use synthetic source trees and in-memory GitHub fixtures.

For pending edits, create a synthetic commit object in an isolated Git object
repository from an explicit reviewed source inventory. No branch or tag needs
to move. Pass that repository and full object SHA to the verifier, use that SHA
as the Windows runner's `-Candidate`, and package Linux with
`WGC_CANDIDATE=FULL_SHA` and that object repository available to Git. The default
Linux package source remains `HEAD`; its file layout is unchanged. Rebuild
matching SDK installs from those source bytes before packaging. A synthetic
snapshot is local test evidence and never a published commit.

| Observed state | Publisher behavior and recovery |
| --- | --- |
| New tag/release, current main | Create a draft, upload both archives, verify, then publish. |
| Same candidate and complete published pair with matching hashes | Successful no-op; no release or asset changes. |
| Matching owned draft with one missing asset | Verify the existing asset, upload only the missing one, then verify both before publication. |
| Upload/API outcome uncertain, or a fresh read does not yet show a completed write | Stop immediately without repeating the write. Rerun the same candidate with the same verified artifacts only after inspecting fresh state; existing matching bytes are preserved. |
| Main advanced | Stop further writes; leave any draft unpublished. Build the newer candidate with its own version decision. |
| Tag points elsewhere, unowned draft, duplicate releases, mismatched/unfinished asset, unknown remote digest, or incomplete published release | Refuse without moving a tag, deleting a release, replacing bytes or adding assets to a published release. Obtain maintainer review; preserve the evidence and existing release. |

Never reuse a tag for a different candidate, use `--clobber`, or repair a
published Linux-only prerelease by appending an unrelated Windows build. Deliver
a new candidate/version instead. The workflow retains build evidence for seven
days and preparation inputs for two; rebuild when evidence or artifacts expire.
No live release, tag creation or upload is part of local verification.

## Production checklist

1. Record the commit, any local diff and its hash, dependency lock, compiler,
   libc and configuration. Keep each target and build type in its own prefix.
2. Run Debug, Release, portability and testing-disabled builds. Check
   cancellation, deadlines and denied routes with both backends. Inspect
   the production archive for test symbols and unexpected network calls.
3. [Move the SDK and test consumers](maintenance.md#test-a-relocated-sdk). Verify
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
