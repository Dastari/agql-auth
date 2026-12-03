# Release process

## Release identities

`agql-auth` is a Git-distributed library (`publish = false`). New releases use
immutable annotated `v<version>` tags, beginning with `v0.19.0`. Historical
`agql-auth/v0.7.0` remains untouched. A Git tag alone is not a published release.
The attached `v<version>.json` records `commit`, `version`, `tag`, and `cargoLock`
(the SHA-256 of the committed lockfile). Both it and `SHA256SUMS` are attested.

Consumers pin the release tag, for example `tag = "v0.19.1"`, as the Git
reference for this library, and record the commit from that release's attached
manifest in their own reviewed pin record. A published release tag is annotated
and is never moved, so the tag and the recorded commit remain one identity; a
consumer lockfile that resolves the tag to a different commit is the detection
point. `scripts/release.py notes` renders this release body from the same
checked release identity, and the publication workflow attaches it.

## Version policy

Source, build script, or Cargo manifest changes since the last reachable `v*`
release tag require an increased SemVer and a new top changelog entry. Breaking
pre-1.0 contracts require a minor bump. CI checks release state and version
policy; release validation additionally runs cargo-semver-checks 0.46.0 against
the latest reachable version tag. Workflow, scripts, lockfile and documentation
maintenance alone do not require a version bump. Review dependency compatibility
when changing the lockfile even though it does not set the library version.

External GitHub Actions use full commit SHA pins with upstream version comments.
Review the selected revision, composite dependencies and downloaded tools when
updating a pin; entry-point pinning does not make transitive downloads immutable.
Workflow tokens default to read-only contents; publication alone receives the
explicit write and attestation permissions it needs. Preserve all validation
lanes and the protected release gate when maintaining workflows, following
[GitHub's secure-use guidance](https://docs.github.com/en/actions/reference/security/secure-use).

## Prepare the release commit

1. Branch from current `main`; update source, version, changelog and migration
   instructions together when contracts change.
2. Commit `Cargo.lock` for reproducible checks. Validation uses Rust 1.90.0 and
   `--locked`. Keep dependencies compatible with that validation toolchain.
3. Run `scripts/check-release-state.sh`,
   `scripts/check-package-release-policy.sh`,
   `python3 -m unittest discover -s scripts -p 'test_*.py'`, and
   `cargo fmt --all -- --check`.
4. Run the explicit Cargo feature validation matrix (never substitute `--all-features`):
   - `cargo clippy --locked --no-default-features --all-targets -- -D warnings`,
     `cargo test --locked --no-default-features`, and
     `RUSTDOCFLAGS='-D warnings' cargo doc --locked --no-default-features --no-deps`.
   - For each optional feature in `graphql`, `password`, `totp`, `oidc`, `oauth2`,
     and `api-tokens`:
     `cargo clippy --locked --no-default-features --features <feature> --all-targets -- -D warnings`
     and `cargo test --locked --no-default-features --features <feature>`.
   - Default features: `cargo clippy --locked --all-targets -- -D warnings`,
     `cargo test --locked`, and `RUSTDOCFLAGS='-D warnings' cargo doc --locked --no-deps`.
   `scripts/release.py` verifies that declared Cargo features match this matrix
   and that `async-graphql` remains optional with `default-features = false`.
   Adding or changing a feature requires updating `scripts/release.py` and the
   explicit CI lanes together. Run `cargo audit` (cargo-audit 0.22.2);
   any ignored advisory needs a disposition in
   [dependency advisories](dependency-advisories.md).
5. Run `cargo semver-checks --baseline-rev "$(python3 scripts/release.py baseline)"
   --default-features --release-type minor` with pinned cargo-semver-checks 0.46.0.
   Without `--release-type minor`, a pre-1.0 minor bump counts as major and every
   breaking-change lint is skipped. A release with breaking changes fails this lane
   by design: record every reported break in the changelog entry's
   `### Breaking changes` section and in a `MIGRATION.md` section for the new
   version, then dispatch with `breaking: true` (see below). The lane checks the Rust
   API only, not behavior or wire formats.
   Report actual executed/skipped SemVer check counts; a permitted minor bump
   does not prove source compatibility. Also run the independent minimal and
   additive consumers and resolved-graph assertions in
   [GraphQL feature selection](graphql-features.md).
6. Review the diff, open a PR, and merge after CI succeeds. Do not tag locally.

The first release stays 0.19.0 if the preparation only changes release machinery,
lockfile and documentation. Its commit is the merged workflow commit, not the
older 1d2e9fe2 source commit. Consumers must resolve the actual release tag.

## Preview the release bill of materials

From a clean committed checkout, run:

```bash
python3 scripts/release.py manifest --output /tmp/agql-auth-release.json
```

The manifest is deterministic for that commit and requires a tracked lockfile.
Preview the release body the same way:

```bash
python3 scripts/release.py notes --output /tmp/agql-auth-release.md
```

## Publish through GitHub Actions

Before the first dispatch, a repository administrator must create the `release`
environment, require Toby (`Dastari`) as a human reviewer, restrict deployment
to `main`, and enable GitHub immutable releases. Merely naming an environment in
YAML does not create reviewer protection. The guard also checks that the designated
human reviewer is configured, failing closed otherwise. The repository owner verifies these
settings; an unprotected environment is not an approved publication route.

Toby dispatches `release.yml` as `Dastari`, from `main`, supplying `version`
(without `v`), `target_ref` (the full current `main` SHA), `prerelease`, and
`breaking`.

`breaking` defaults to `false`, and then any cargo-semver-checks failure blocks
publication. Set it to `true` only for a release that declares breaking changes.
The guard then runs `python3 scripts/release.py check-breaking`, which requires the
next breaking version after the last tag (`0.y+1.0` or `1.0.0` before 1.0, `x+1.0.0` after),
a `### Breaking changes` section in the top changelog entry, and a `MIGRATION.md`
section naming the version. The SemVer job still runs every lint and uploads its
report as the `semver-report` artifact, but its findings no longer block the
release. Review that report against the changelog before approving.
The protected entry job requires human approval before validation. The workflow
checks current `main` and an unused tag, runs CI and SemVer lanes, rechecks
current `main`, generates and attests assets, pushes an annotated tag, assembles
a draft release with every asset, then publishes it. No library binary is built
and no crates.io publication occurs.

Download both assets from the resulting release. Run `sha256sum -c SHA256SUMS`
and `gh attestation verify <asset> --repo Dastari/agql-auth` for each asset.
Compare the peeled tag SHA to the manifest `commit` and the selected merged SHA.
Consumer repositories record the tag, commit and manifest digest after review.

## Failure and rollback

Before tagging, fix the branch and rerun validation. Never move, delete or reuse
a published version tag. If publication fails after tagging, retain the tag and
recover the exact attested assets from the workflow artifact into the draft for
that tag; do not regenerate them from a different commit. If `main` advances
during validation, the publication job fails and a new dispatch must validate
the new commit. Correct a defective published source through a new version.
