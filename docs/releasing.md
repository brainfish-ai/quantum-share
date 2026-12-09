# Releasing

Releases are cut from `main` by merging a release pull request. Nobody tags by hand.

## How a release happens

1. **Commits on `main` decide the version.** Release Please reads the
   [Conventional Commits](https://www.conventionalcommits.org/) since the last release:
   - `fix:` gives a patch release;
   - `feat:` gives a minor release;
   - `feat!:`, or a `BREAKING CHANGE:` footer, gives a major release.

   `docs:` and `deps:` appear in the changelog without changing the version on their own. `ci:`, `build:`,
   `chore:`, `refactor:`, `style:` and `test:` are left out of the changelog.
2. **A release pull request stays open.** `.github/workflows/release-please.yml` keeps a pull request titled
   `chore: release X.Y.Z` up to date. It sets the version in:
   - `Cargo.toml` (`workspace.package.version`) and the six workspace crates in `Cargo.lock`;
   - `web/package.json` and `web/package-lock.json`;
   - `version.txt`.

   It also adds the release notes to `CHANGELOG.md`.
3. **Merging it releases.** Release Please tags the merge commit `vX.Y.Z` and creates the GitHub Release with the
   changelog. Then `.github/workflows/release.yml` runs:
   1. **Plan.** Checks that the tag matches the versions in `Cargo.toml` and `web/package.json`.
   2. **Build `qshare`** for `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `x86_64-apple-darwin`,
      `aarch64-apple-darwin` and `x86_64-pc-windows-msvc`. The Linux builds are static musl binaries made with
      `cargo zigbuild`, and also build the API server for the Docker image. Builds use `--locked` and no cache.
   3. **Images.** Pushes multi-arch (`linux/amd64`, `linux/arm64`) images to
      `ghcr.io/brainfish-ai/quantum-share` (the API server) and `ghcr.io/brainfish-ai/quantum-share-web` (nginx
      with the web app). Tags are `X.Y.Z`, `X.Y`, `X` and `latest`. The API image packages the same musl
      binaries as the archives (`Dockerfile.release`). Each image gets a build provenance attestation.
   4. **Publish.** Uploads `qshare-X.Y.Z-<target>.tar.gz` (`.zip` for Windows) and `SHA256SUMS` to the GitHub
      Release, with a build provenance attestation covering every archive.
   5. **Production.** Calls `.github/workflows/deploy.yml` for the `production` environment. It waits for a
      reviewer to approve, deploys the Worker to share.brainfish.ai, then checks `/health` and `/api/config`.

Staging deploys on every push to `main` as before, so the release commit reaches staging before production.

## One-time setup

Do these before merging the first release pull request.

1. **Let Actions open pull requests.** **Settings** > **Actions** > **General** > **Workflow permissions**: tick
   **Allow GitHub Actions to create and approve pull requests**. Release Please needs it to open the release
   pull request.
2. **Create the `production` environment.** **Settings** > **Environments** > **New environment** > `production`:
   - **Required reviewers**: the people who approve production deploys.
   - **Deployment branches and tags**: **Selected branches and tags**, then add the branch `main` and the tag
     pattern `v*`. A release started by Release Please runs on `main`, and one started by a tag push runs on
     the tag.
   - Optionally, move the Cloudflare and Resend secrets into this environment so that only approved jobs can
     read them.

   GitHub creates environments that don't exist yet on first use, with no protection. Create this one first.
3. **Optional: `RELEASE_PLEASE_TOKEN`.** GitHub doesn't run workflows for pull requests or tags created with
   the built-in `GITHUB_TOKEN`. That has two effects:
   - CI doesn't start on the release pull request by itself. Close and reopen the pull request to start it.
   - The release workflow can't start from the tag push, so `release-please.yml` calls it directly.

   To avoid closing and reopening the pull request, add a repository secret `RELEASE_PLEASE_TOKEN`. Use a GitHub
   App installation token or a fine-grained token for this repository, with **Contents** and **Pull requests**
   set to read and write. With it, the tag push starts the release workflow, and `release-please.yml` doesn't
   call it a second time.
4. **Attestations on a private repository.** Artifact attestations on private repositories need GitHub
   Enterprise Cloud. If the organisation isn't on it, the attestation steps fail. Set the repository variable
   `ATTESTATIONS` to `false` to skip them; the archives still get `SHA256SUMS`.
5. **Package access.** The images are private while the repository is. The `org.opencontainers.image.source`
   label links them to this repository, so they take its access settings. To pull, log in with a token that has
   `read:packages`:

   ```bash
   echo "$TOKEN" | docker login ghcr.io -u <user> --password-stdin
   ```

The Cloudflare secrets, `CLOUDFLARE_SAAS_ZONE` and the DNS records are in
[deploy-cloudflare.md](deploy-cloudflare.md).

## Cutting a release

1. Open the release pull request (**Pull requests**, label `autorelease: pending`). Check the version and
   `CHANGELOG.md`. Edit the changelog in the pull request if you need to.
2. Make sure CI passes on it. Without `RELEASE_PLEASE_TOKEN`, close and reopen it first.
3. Merge it.
4. In **Actions** > **Release Please**, the **Release** job builds and publishes. When it reaches
   **Production**, approve the deployment.
5. Check https://share.brainfish.ai and the release page.

The first release is `1.0.0`. Its changelog starts after the merge of pull request #1
(`bootstrap-sha` in `release-please-config.json`), because older commit messages describe work that was later
undone. Add a short summary of 1.0 to the top of its changelog in the release pull request.

To choose the version yourself, add a `Release-As: 2.0.0` footer to a commit on `main`. The release pull request
then uses that version.

### Pre-releases

A version with a suffix, such as `1.1.0-rc.1`, is published as a GitHub pre-release with images tagged
`1.1.0-rc.1` only. It isn't tagged `latest` and isn't deployed to production.

### Releasing again, or from a tag pushed by hand

- **Actions** > **Release** > **Run workflow** with an existing tag rebuilds and uploads the assets again
  (`--clobber`). Turn off **deploy** to skip production.
- Pushing a `vX.Y.Z` tag starts the same workflow. The tag has to match the versions in `Cargo.toml` and
  `web/package.json`, or the plan step stops the run. If the release doesn't exist yet, the workflow creates
  it with generated notes.

## Checking a download

```bash
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify qshare-1.2.3-x86_64-unknown-linux-musl.tar.gz --repo brainfish-ai/quantum-share
gh attestation verify oci://ghcr.io/brainfish-ai/quantum-share:1.2.3 --repo brainfish-ai/quantum-share
```

## Rolling back

- **Production Worker.** From `crates/quantum-share-worker`, run `npx wrangler rollback --env production`. Or
  run **Deploy** by hand for `production` with the previous tag in **ref**.
- **Images.** Point deployments at the previous `X.Y.Z` tag. Published tags aren't overwritten except by
  re-running a release.
- **A bad release.** Fix forward with a `fix:` commit and release again. Don't delete a published tag or
  release: Release Please uses them to find the previous version.

## Dry runs

A pull request that changes any of these runs the release workflow as a dry run:
- `release.yml`, `deploy.yml`, `Dockerfile`, `Dockerfile.release`;
- `Cargo.lock`;
- the CLI crate.

The dry run builds every archive and both multi-arch images. It doesn't log in to ghcr.io, push, attest,
upload or deploy.

CI also runs actionlint on every workflow, and checks that every action is pinned to a full commit SHA.
Dependabot keeps the pins up to date.

## Where things are

| File | Role |
| --- | --- |
| `release-please-config.json`, `.release-please-manifest.json` | Versioning rules, changelog sections, files to bump |
| `.github/workflows/release-please.yml` | Release pull request, tag and GitHub Release |
| `.github/workflows/release.yml` | Archives, checksums, images, attestations, production deploy |
| `.github/workflows/deploy.yml` | Worker deploy and health check, for staging and production |
| `Dockerfile.release` | API image from the release binaries |
| `CHANGELOG.md` | Written by Release Please |
