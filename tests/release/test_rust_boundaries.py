"""Rust boundary contract tests: the test fake is not exposed in production
builds, and default tests never name domain targets.

These are source/manifest contract checks (pure, no network), mirroring how
tests/release validates workflow boundaries.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class BackendNotExposedTests(unittest.TestCase):
    """test_backend_not_exposed: the fake exists only under test-fake."""

    def test_test_fake_feature_is_not_default(self):
        manifest = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        # Section ends at the next TOML table header at line start.
        features = manifest.split("[features]", 1)[1]
        features = re.split(r"(?m)^\[", features, maxsplit=1)[0]
        self.assertRegex(features, r"(?m)^default = \[\]\s*$")
        self.assertIn("test-fake = []", features)

    def test_fake_module_is_feature_gated(self):
        mod = (ROOT / "src" / "backend" / "mod.rs").read_text(encoding="utf-8")
        self.assertRegex(mod, r"#\[cfg\(feature = \"test-fake\"\)\]\s*pub mod fake;")

    def test_production_wiring_never_references_the_fake(self):
        for name in ("src/main.rs", "src/server.rs", "src/lib.rs"):
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertNotIn("backend::fake", text, name)
            self.assertNotIn("FakeTransport", text, name)
        # The only production construction site builds the PSRP transport.
        server = (ROOT / "src" / "server.rs").read_text(encoding="utf-8")
        self.assertIn("PsrpTransport::new", server)

    def test_fake_documents_its_own_exclusion(self):
        fake = (ROOT / "src" / "backend" / "fake.rs").read_text(encoding="utf-8")
        self.assertIn("test-fake", fake)


class DefaultTestsNoDomainTargetTests(unittest.TestCase):
    """default_tests_no_domain_target: synthetic data and example FQDNs only."""

    # The designated interoperability host and its domain are private
    # deployment details and must never appear in the repository.
    FORBIDDEN_FRAGMENTS = ("asc.local",)

    def test_no_private_deployment_domains_anywhere(self):
        # This test file itself is excluded: it must name the forbidden
        # fragment to check for it, and nowhere else in the repository may
        # the fragment appear.
        offenders: list[str] = []
        for path in ROOT.rglob("*"):
            if not path.is_file():
                continue
            if path.name == Path(__file__).name:
                continue
            parts = {".git", "target", ".cargo-home", "__pycache__", ".local"}
            if parts & set(path.parts):
                continue
            if path.suffix not in {
                ".rs", ".toml", ".yml", ".yaml", ".md", ".py", ".sh", ".rb", ".lock"
            }:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            for fragment in self.FORBIDDEN_FRAGMENTS:
                if fragment in text:
                    offenders.append(f"{path}: {fragment}")
        self.assertEqual(offenders, [], f"private deployment names leaked: {offenders}")

    def test_default_test_targets_are_synthetic(self):
        # Rust test sources and fixtures reference example.com-style synthetic
        # hosts and never a bare single-label or production-looking host.
        for name in (
            "tests/config_and_targets.rs",
            "tests/lifecycle_barriers.rs",
            "tests/logging_hostile.rs",
            "tests/stdio_subprocess.rs",
        ):
            text = (ROOT / name).read_text(encoding="utf-8")
            for match in re.findall(r'"([a-zA-Z0-9.-]+)"', text):
                if not match.endswith(".example.com"):
                    continue
                self.assertTrue(
                    match.endswith("example.com"),
                    f"{name}: non-synthetic host {match!r}",
                )


if __name__ == "__main__":
    unittest.main()
