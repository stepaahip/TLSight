# Releasing

A release is a SemVer tag `vX.Y.Z` on `main`. The workflow `.github/workflows/release.yml`
builds and publishes it. A tag with a suffix, such as `v1.0.0-rc.1`, is a pre-release.

## What the workflow does

1. **Verify.** The tag is SemVer and points to a commit on `main`. The version is the same in
   `src/tlsight/common/version.py`, in `docker-compose.yml` and as a section of `CHANGELOG.md`.
   A pre-release may use the `[Unreleased]` section.
2. **CI.** The same lint, tests and scans as for every commit.
3. **Build.** The images `edge`, `web` and `worker` are built for `linux/amd64` and
   `linux/arm64` and scanned with Trivy. A HIGH or CRITICAL finding with a fix stops the
   release before anything is pushed.
4. **Publish.** The images are pushed to `ghcr.io/stepaahip/tlsight/<component>` with an SBOM
   and signed with cosign. Every release gets the tag `X.Y.Z`, and a final release also gets
   `X.Y` and `latest`.
5. **GitHub Release.** The release notes are the CHANGELOG section plus a quick start and the
   image digests. `docker-compose.yml` and `env.example` are attached, so the release can be
   installed without the source code.

A failed release is fixed with a new tag (the next patch or `-rc.N`). A published tag is never
moved.

## Verifying an image

The signatures use the Sigstore bundle format, so cosign 3 or newer is needed:

```bash
cosign verify ghcr.io/stepaahip/tlsight/web:X.Y.Z \
  --certificate-identity-regexp '(?i)^https://github.com/stepaahip/tlsight/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Steps for a maintainer

1. On a feature branch, make the release commit:
   - `src/tlsight/common/version.py` sets `__version__ = "X.Y.Z"`.
   - `docker-compose.yml` uses the three images with the tag `X.Y.Z`.
   - In `CHANGELOG.md`, `[Unreleased]` becomes `## [X.Y.Z] - YYYY-MM-DD`, with a new empty
     `[Unreleased]` above it and the compare links at the end.
   - `docs/roadmap.md` marks the delivered items.
2. Merge to `main` with `--no-ff` after green CI and a check on a real host.
3. Tag and push:

   ```bash
   git checkout main && git pull --ff-only
   git tag -a vX.Y.Z -m "TLSight X.Y.Z"
   git push origin main vX.Y.Z
   ```

4. Watch the Release workflow. Then install the release on a host from the two attached files
   and check that the UI shows `vX.Y.Z`.
5. Set `__version__` to the next `-dev` version on the next feature branch.
