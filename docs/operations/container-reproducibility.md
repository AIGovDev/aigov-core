# Container image reproducibility

Status: **verified on GitHub-hosted runners** (`.github/workflows/reproducibility-ci.yml`). On commit `1eea1e23`, run `46883826265` passed its comparison on two runners, and its second attempt (a rerun of the same commit, on two more runners) produced the same image manifest and the same binary, wheel and sdist digests.
The comparison runs two independent GitHub-hosted runners on the same commit. It is reproducibility between two runners of this
repository. It is not an independent third-party audit.

## What makes the image reproducible

1. **Base images pinned by digest.** `rust:1-bookworm@sha256:…` (builder) and `debian:bookworm-slim@sha256:…` (runtime).
2. **Package sources pinned to a Debian snapshot.** The runtime stage uses `snapshot.debian.org` at `DEBIAN_SNAPSHOT`
   (a date). Every build installs the same package versions.
3. **Install-time logs and caches removed in the same layer.** `/var/log/apt`, `/var/log/dpkg.log`, `/var/log/alternatives.log`
   and the ldconfig cache record the time of the run. They are removed in the layer that creates them.
4. **Timestamps normalized.** The image is exported as an OCI layout with `rewrite-timestamp=true` from a docker-container builder.
   The rewrite did not cover every entry (directories and files created by `RUN` kept the build's wall-clock time, observed between
   two runs of one commit). The final `RUN` of the runtime stage therefore sets every entry newer than `SOURCE_DATE_EPOCH` to that date.
   It skips the read-only runtime mounts (`/etc/hosts`, `/etc/resolv.conf`, `/sys`, `/proc`, `/dev`).
5. **Locked build inputs.** The Rust build uses `cargo build --locked` inside the digest-pinned builder image, with a remapped
   source path. The wheel and sdist use a pinned build frontend (`build==1.2.2.post1`) and a deterministic sdist repack.

## How the comparison works

Each runner builds the image and writes `image.oci.tar`, then `scripts/repro/image_forensics.py describe` records, for every layer,
one line per tar entry (name, type, mode, owner, mtime, size, link target, content hash) and the image config. The compare job
prints the manifest digest of each image, the layer digests, and, for every differing layer, the differing entries and fields.
The Core binary, wheel and sdist are compared by complete SHA-256.

## Updating the snapshot (security updates)

Snapshot history: `20261101T000000Z` was superseded on 2026-12-02. Its security index still had `libpq5` 15.19 and `libpam-modules`
1.5.2-6+deb12u2, which the vulnerability scan (Trivy, HIGH) reported as fixed in `libpq5` 15.20-0+deb12u1 and
`libpam-modules` 1.5.2-6+deb12u3. The bookworm-security index of `20261202T000000Z` contains those fixed versions, so the date moved to
`20261202T000000Z`. The main index of that date still carries the older package versions; the security line supplies the fixed ones.

`20261202T000000Z` was superseded on 2026-12-11. The runtime Trivy scan of run `48777451455` (on `87653c6d`) reported 10 HIGH findings with
fixes: `util-linux` 2.38.1-5+deb12u4 (CVE-2026-53613; `bsdutils`, `libblkid1`, `libmount1`, `libsmartcols1`, `libuuid1`, `mount`,
`util-linux`, `util-linux-extra`) and `glibc` 2.36-9+deb12u15 (CVE-2026-136270; `libc6`, `libc-bin`). The `20261202` snapshot still
has util-linux 2.38.1-5+deb12u3 and glibc 2.36-9+deb12u14. Test of the snapshot suites in a container: `20261208` still has the
older versions; `20261209`, `20261210` and `20261211` have the fixed versions. The date moved to `20261209T000000Z`, the earliest tested date. The `20261210T120000Z` snapshot checked for the Compose verification also contained those fixed versions, but the committed runtime image keeps the earlier tested snapshot.

`20261209T000000Z` was superseded on 2026-12-16 (`DEBIAN_SNAPSHOT=20261216T000000Z`). The post-merge `container-runtime` run on the `staging` merge commit `7d417355` (run `49751025443`) failed the Trivy image scan on two HIGH findings with fixes, both from the `shadow-utils` source package: `login` and `passwd`, `CVE-2026-150246`. Installed `1:4.13+dfsg1-1+deb12u2`, fixed `1:4.13.1+dfsg1-0+deb12u1`. The fixed package was first seen in the Debian security archive at `20261215T201358Z`, so the `20261209` snapshot cannot contain it. In the `20261209` `bookworm-security` index there is no `login` at all, and apt's candidate is the vulnerable version. The `20261216` `bookworm-security` index contains `1:4.13.1+dfsg1-0+deb12u1` for both binaries. A simulated `apt-get upgrade` against the pinned base image `debian:bookworm-slim@sha256:734a72b3…` shows the fixed versions as the candidates, and no package is removed. The same upgrade also moves the util-linux family, `glibc`, the PAM packages and two small libraries.

Security fixes reach the image only when the snapshot date moves. The update is a reviewed change:

1. Choose a date for which `snapshot.debian.org` has the bookworm, bookworm-updates and bookworm-security suites.
2. Change `ARG DEBIAN_SNAPSHOT` in `Dockerfile`.
3. Run `reproducibility-ci.yml` (two runners must produce identical manifests) and `container-runtime.yml` (clean build, trivy scan of
   the result; the scan still fails the job on CRITICAL and HIGH findings with a fix available).
4. Record the old and new dates in the change description.

The vulnerability scan is not weakened by the pin: `container-runtime.yml` builds from the same Dockerfile and scans the result.

## Root cause of the first differences (for the record)

The first comparison (run `46873386513`, `11ba416c`-era image) showed layer 2 (the runtime package install) with identical file
contents, but four entries differed: `/var/log/apt/history.log`, `/var/log/apt/term.log`, `/var/log/dpkg.log` and the ldconfig aux-cache.
These record the time of the run. Removing them in the same layer fixed the layer. A second cause was the timestamp rewrite (above).
A third finding: the first snapshot date was older than security fixes, and the container scan failed on 38 HIGH findings; the snapshot
is now `20261202`, where the fixed package versions are available.

## Not yet pinned

- The BuildKit image of the docker-container builder is the one the runner's buildx selects. Its version is recorded per run
  (`buildx-version.txt`). Pinning it to a digest needs the digest of a chosen `moby/buildkit` image, a separate reviewed change. Until then
  the comparison is between two runners that select the same builder, which is what the job checks.
- The builder stage's own apt packages (`build-essential`-class tools) are not snapshot-pinned in this change. They do not reach the runtime image.
