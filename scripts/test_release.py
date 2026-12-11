"""Exercise release rejection paths in disposable repositories."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("release", Path(__file__).with_name("release.py"))
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.previous_root = release.ROOT
        release.ROOT = self.root
        self.addCleanup(setattr, release, "ROOT", self.previous_root)
        self.git("init", "-q")
        self.git("config", "user.name", "Release test")
        self.git("config", "user.email", "release@example.invalid")
        self.write_package("0.19.0")
        (self.root / "CHANGELOG.md").write_text("# Changelog\n\n## 0.19.0\n\nInitial\n")
        (self.root / "Cargo.lock").write_text("version = 4\n")
        (self.root / "src").mkdir()
        (self.root / "src/lib.rs").write_text("pub fn existing() {}\n")
        self.commit()
        self.git("tag", "v0.19.0")

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args], stderr=subprocess.PIPE)

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")

    def write_package(self, version, publish="false", features=None, graphql_dep=None):
        if features is None:
            features = (
                '[features]\n'
                'default = ["graphql", "password", "totp", "oidc", "oauth2", "api-tokens"]\n'
                'graphql = ["dep:async-graphql"]\n'
                'password = ["dep:argon2", "dep:futures-channel"]\n'
                'totp = ["dep:sha1", "dep:hmac", "dep:data-encoding", "dep:percent-encoding"]\n'
                'oidc = ["dep:percent-encoding"]\n'
                'oauth2 = ["dep:percent-encoding"]\n'
                'api-tokens = []\n'
                'pqc = ["dep:ml-dsa", "dep:pkcs8", "getrandom/sys_rng"]\n'
            )
        if graphql_dep is None:
            graphql_dep = (
                '[dependencies]\n'
                'async-graphql = { version = "7", default-features = false, optional = true }\n'
            )
        (self.root / "Cargo.toml").write_text(
            '[package]\nname = "agql-auth"\nversion = "' + version + '"\n'
            'repository = "https://github.com/Dastari/agql-auth"\npublish = '
            + publish + '\n' + features + graphql_dep)

    def test_documentation_only_keeps_version(self):
        (self.root / "README.md").write_text("Release documentation\n")
        with contextlib.redirect_stdout(io.StringIO()):
            release.check_policy()

    def test_source_change_requires_bump(self):
        (self.root / "src/lib.rs").write_text("pub fn changed() {}\n")
        with self.assertRaisesRegex(ValueError, "version bump"):
            release.check_policy()

    def test_bump_requires_matching_changelog(self):
        self.write_package("0.19.1")
        with self.assertRaisesRegex(ValueError, "top changelog"):
            release.check_policy()
        (self.root / "CHANGELOG.md").write_text("# Changelog\n\n## 0.19.1\n\nFixed\n")
        with contextlib.redirect_stdout(io.StringIO()):
            release.check_policy()

    def declare_release(self, version, breaking_section=True, migration=True):
        self.write_package(version)
        section = "### Breaking changes\n\n- Changed\n" if breaking_section else "### Fixed\n\n- Fixed\n"
        (self.root / "CHANGELOG.md").write_text(
            f"# Changelog\n\n## {version}\n\n{section}\n## 0.19.0\n\n### Breaking changes\n")
        if migration:
            (self.root / "MIGRATION.md").write_text(f"# Migration\n\n## 0.19.0 to {version}: notes\n")

    def test_declared_breaking_release_passes_the_gate(self):
        for version in ("0.20.0", "1.0.0"):
            self.declare_release(version)
            with contextlib.redirect_stdout(io.StringIO()):
                release.check_breaking()

    def test_declared_breaking_release_requires_the_next_breaking_version(self):
        for version in ("0.19.1", "0.21.0", "0.20.1", "1.0.1", "1.1.0", "2.0.0"):
            self.declare_release(version)
            with self.assertRaisesRegex(ValueError, "next breaking version"):
                release.check_breaking()

    def test_declared_breaking_release_requires_changelog_and_migration(self):
        self.declare_release("0.20.0", breaking_section=False)
        with self.assertRaisesRegex(ValueError, "Breaking changes"):
            release.check_breaking()
        self.declare_release("0.20.0", migration=False)
        (self.root / "MIGRATION.md").unlink(missing_ok=True)
        with self.assertRaisesRegex(ValueError, "MIGRATION.md"):
            release.check_breaking()

    def test_migration_heading_rejects_substring_collisions_and_prose(self):
        self.declare_release("0.20.0", migration=False)
        for bad_migration in (
            "# Migration\n\n## 0.19.0 to 0.20.01: notes\n",
            "# Migration\n\n## 0.19.0 to 0.20.0.1: notes\n",
            "# Migration\n\n## 0.19.0 to 0.20.0-rc1: notes\n",
            "# Migration\n\nUpgrade to 0.20.0 is documented elsewhere.\n",
            "# Migration\n\n### 0.19.0 to 0.20.0: wrong heading level\n",
            "# Migration\n\n## proto 0.20.0: not a version range\n",
        ):
            (self.root / "MIGRATION.md").write_text(bad_migration)
            with self.assertRaisesRegex(ValueError, "MIGRATION.md"):
                release.check_breaking()
        for good_migration in (
            "# Migration\n\n## 0.19.0 to 0.20.0: notes\n",
            "# Migration\n\n## 0.19.0 to 0.20.0\n",
            "# Migration\n\n## 0.19.0 to 0.20.0 (breaking)\n",
        ):
            (self.root / "MIGRATION.md").write_text(good_migration)
            with contextlib.redirect_stdout(io.StringIO()):
                release.check_breaking()

    def test_breaking_bump_rule(self):
        self.assertTrue(release.is_breaking_bump((0, 26, 0), (0, 27, 0)))
        self.assertTrue(release.is_breaking_bump((0, 26, 0), (1, 0, 0)))
        self.assertTrue(release.is_breaking_bump((1, 4, 2), (2, 0, 0)))
        self.assertFalse(release.is_breaking_bump((0, 26, 0), (1, 0, 1)))
        self.assertFalse(release.is_breaking_bump((0, 26, 0), (1, 1, 0)))
        self.assertFalse(release.is_breaking_bump((0, 26, 0), (2, 0, 0)))
        self.assertFalse(release.is_breaking_bump((1, 4, 2), (1, 5, 0)))
        self.assertFalse(release.is_breaking_bump((0, 26, 0), (0, 26, 1)))

    def test_reject_registry_publication(self):
        self.write_package("0.19.0", publish="true")
        with self.assertRaisesRegex(ValueError, "publish must remain false"):
            release.check_state()

    def test_new_features_require_validation_lanes(self):
        self.write_package("0.19.0", features='[features]\nnew = []\n')
        with self.assertRaisesRegex(ValueError, "explicit CI validation matrix"):
            release.check_state()

    def test_graphql_dependency_must_stay_optional_without_default_features(self):
        for bad_dep in (
            '[dependencies]\nasync-graphql = "7"\n',
            '[dependencies]\nasync-graphql = { version = "7", default-features = false }\n',
            '[dependencies]\nasync-graphql = { version = "7", default-features = true, optional = true }\n',
            '[dependencies]\nasync-graphql = { version = "7", default-features = false, optional = true, features = ["graphiql"] }\n',
        ):
            self.write_package("0.19.0", graphql_dep=bad_dep)
            with self.assertRaisesRegex(ValueError, "async-graphql must stay optional"):
                release.check_state()

    def test_historical_qualified_tags_are_not_baselines(self):
        self.git("tag", "agql-auth/v9.0.0")
        self.git("tag", "v99.0.0-preview")
        self.assertEqual(release.latest_tag(), "v0.19.0")

    def test_manifest_is_deterministic_and_binds_committed_lock(self):
        output = self.root / "release.json"
        with contextlib.redirect_stdout(io.StringIO()):
            release.manifest(output)
            first = output.read_bytes()
            release.manifest(output)
        self.assertEqual(first, output.read_bytes())
        data = json.loads(first)
        self.assertEqual(data["commit"], self.git("rev-parse", "HEAD").decode().strip())
        self.assertEqual(data["tag"], "v0.19.0")
        self.assertEqual(data["cargoLock"], release.hashlib.sha256((self.root / "Cargo.lock").read_bytes()).hexdigest())
        (self.root / "Cargo.lock").write_text("version = 3\n")
        with self.assertRaisesRegex(ValueError, "clean committed tree"):
            release.manifest(output)

    def test_notes_pin_the_tag_and_record_the_manifest_commit(self):
        output = self.root / "notes.md"
        with contextlib.redirect_stdout(io.StringIO()):
            release.notes(output)
        body = output.read_text()
        commit = self.git("rev-parse", "HEAD").decode().strip()
        self.assertIn('tag = "v0.19.0"', body)
        self.assertIn(commit, body)
        self.assertIn("attached manifest", body)
        self.assertIn("never moved", body)

    def test_untracked_lock_is_rejected(self):
        self.git("rm", "--cached", "Cargo.lock")
        self.git("commit", "-qm", "untrack lock")
        with self.assertRaises(subprocess.CalledProcessError):
            release.manifest(self.root / "release.json")


if __name__ == "__main__":
    unittest.main()
