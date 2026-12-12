# Releasing

Releases are SemVer tags `vX.Y.Z` on `main`; `.github/workflows/release.yml` does the rest.
A tag with a suffix (`v1.0.0-rc.1`) is a pre-release.

## What the pipeline does

1. **verify:** the tag is SemVer and on `main`; `src/tlsight/common/version.py` has this
   version; `CHANGELOG.md` has the section `## [X.Y.Z]` (a pre-release may still use
   `[Unreleased]`); `docker-compose.yml` uses `ghcr.io/stepaahip/tlsight/<component>:X.Y.Z`.
2. **ci:** the whole `ci.yml` (lint, tests, SonarQube when configured, gitleaks, Trivy).
3. **build:** each image (`edge`, `web`, `worker`) for `linux/amd64` and `linux/arm64`, scanned
   with Trivy (HIGH/CRITICAL with a fix fail the release) and only then pushed by digest with an
   SBOM. arm64 runs on a native arm64 runner when the repository is public, with QEMU emulation
   while it is private.
4. **publish:** joins the platforms into one image per component and tags it: always `X.Y.Z`;
   final releases also `X.Y` and `latest`. Signs it with cosign (keyless) when the repository
   is public; private: not signed (CLAUDE.md exceptions).
5. **release:** a GitHub Release with the CHANGELOG section, install commands, the image
   digests, a `cosign verify` example (when signed) and the files `docker-compose.yml` and
   `env.example`.

Nothing is pushed if any step before it fails. A failed release is fixed with a new tag (next
patch or `-rc.N+1`); never move a published tag.

## Steps

1. Read the documentation and every README once more; fix what is stale (on the feature branch).
2. On the feature branch, the release commit:
   - `src/tlsight/common/version.py`: `__version__ = "X.Y.Z"` (or `X.Y.Z-rc.N`);
   - `docker-compose.yml`: the three images `ghcr.io/stepaahip/tlsight/<component>:X.Y.Z`;
   - `CHANGELOG.md`: rename `[Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD`, add an empty
     `[Unreleased]` above it and the compare links at the end (a release candidate may keep
     `[Unreleased]`);
   - `docs/roadmap.md`: the items verified for this release.
3. Merge to `main` with `--no-ff` after green CI and a check on a real host.
4. Tag and push:

   ```bash
   git checkout main && git pull --ff-only
   git tag -a vX.Y.Z -m "TLSight X.Y.Z"
   git push origin main vX.Y.Z
   ```

5. Watch the Release workflow in the Actions tab. Then check on a host: download the two files
   from the GitHub Release, `docker compose pull && docker compose up -d`, the UI shows
   `vX.Y.Z`.
6. After the release: `__version__` to the next `-dev` version on the next feature branch.

Private packages (while the repository is private) need a login on the host first:
`docker login ghcr.io -u <user>` with a personal access token (classic) that has only
`read:packages`.

Release tags cannot be protected on GitHub Free for a private repository (CLAUDE.md
exceptions): only the owner pushes `v*` tags.

## Going public

Done once, at a release candidate (owner decision 2026-12-11), in this order:

1. Before: gitleaks over the full history (the CI job does it on every run; check its result)
   and a look through the history for real host names and personal data.
2. Repository: Settings → General → Danger Zone → Change visibility → Make public.
3. Packages: on the account's Packages tab, for each of `tlsight/edge`, `tlsight/web`,
   `tlsight/worker`: Package settings → Danger Zone → Change visibility → Public.
4. Settings → Rules → Rulesets: `main` (pull request, green CI) and tags `v*` (only the owner).
5. Settings → Code security: private vulnerability reporting, Dependabot alerts; Code scanning
   receives the Trivy SARIF from the next CI run by itself.
6. SonarQube Cloud: import the repository, switch Automatic Analysis off, add the secret
   `SONAR_TOKEN` to the repository.
7. CLAUDE.md: drop the exceptions that no longer apply (SonarQube, rulesets and Code scanning,
   image signing). The next release is signed and built natively on arm64 by itself.
