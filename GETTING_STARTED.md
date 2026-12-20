# Getting Started

This guide walks the full lifecycle of scafctl-plugin-auth-openshift: from a fresh scaffold to a
published catalog release. Run the steps in order the first time.

## Prerequisites

- Go (matching the version in [go.mod](go.mod))
- [scafctl](https://github.com/oakwood-commons/scafctl)
- [golangci-lint](https://golangci-lint.run)
- [GitHub CLI](https://cli.github.com) (`gh`), authenticated with admin rights on the repo
- Commit signing configured (GPG or SSH). All commits must be signed and DCO signed-off.

## 1. Resolve dependencies and make the first push

The initial scaffold does not include `go.sum` -- CI fails until you generate and
push it.

~~~bash
go mod tidy
git add go.mod go.sum
git commit -s -S -m "chore: add go.sum"
git push
~~~

`-s` adds the DCO sign-off; `-S` signs the commit. Both are required by the
branch ruleset.

## 2. Apply repository governance

If this repository was created with the template's `create_repo=true` flow, the
rulesets and merge settings are already in place -- skip to step 3.

If you scaffolded locally and created the GitHub repo separately, apply the same
governance now:

~~~bash
bash scripts/configure-repo.sh
~~~

This sets squash-only merges, branch and tag rulesets (signed commits, linear
history, required CI checks `CI / DCO`, `CI / Lint`, `CI / Test`, and
`CI / Validate`), and security features. Organization admins keep a bypass so
they can force-merge when necessary.

If migrating an existing repository whose `main branch protection` ruleset
still requires the legacy `Lint` and `Test` check names, update that ruleset in
GitHub **Settings -> Rules -> Rulesets -> main branch protection** (or via
`gh api -X PUT repos/<owner>/<repo>/rulesets/<id>`) to require `CI / DCO`,
`CI / Lint`, `CI / Test`, and `CI / Validate` so merges are not blocked waiting
for retired check names.

## 3. Day-to-day development

~~~bash
scafctl run action ci  # format-check, lint, test, build
~~~

Open changes as pull requests against `main`:

- The repo is **squash-only**. The GitHub UI shows "the selected merge method
  (merge) is not allowed" if you pick *Create a merge commit* -- that is by
  design. Choose **Squash and merge**.
- PRs require one approval, passing `CI / DCO`, `CI / Lint`, `CI / Test`, and
  `CI / Validate` checks, and signed commits.

## 4. Verify end-to-end locally

~~~bash
scafctl run action build
scafctl build plugin --force --name openshift --kind auth-handler --version 99.0.0 --platform "$(go env GOOS)/$(go env GOARCH)=dist/scafctl-plugin-auth-openshift"
scafctl validate -f examples/solution.yaml
scafctl auth login openshift
~~~

Confirm the host registers the **openshift** auth handler and that
login establishes authenticated state.

## 5. Publish a release

Releases are tag-driven. Pushing a `v*` tag triggers the shared release workflow
(`oakwood-commons/.github/.github/workflows/plugin-release.yml@v1`), which
verifies tests, builds six platform archives with GoReleaser v2, generates
archive SBOMs, signs release checksums and OCI artifacts with keyless Cosign,
publishes the catalog artifact, **and refreshes the catalog index** so the
plugin is discoverable.

No static publishing PAT is required. The workflow authenticates to `ghcr.io`
using the job-scoped `GITHUB_TOKEN` (`packages: write`). Before the first
release on a new repository, ensure an org admin has granted this repository
**Write** Actions access on the shared `catalog-index` GHCR package.

Then, once your changes are merged to `main`:

~~~bash
git checkout main && git pull
git tag -s v0.1.0 -m "v0.1.0"
git push origin v0.1.0
~~~

This creates a signed `v0.1.0` tag and pushes it. Watch the **Release** workflow
in the Actions tab; when it completes, the plugin is published and the catalog
index is updated.

## Reference

- Release details and required permissions: see the **Release** section of [README.md](README.md).
- Provider/auth-handler semantics and conventions: see [.github/copilot-instructions.md](.github/copilot-instructions.md) and [AGENTS.md](AGENTS.md).
