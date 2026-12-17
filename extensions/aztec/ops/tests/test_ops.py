# SPDX-License-Identifier: LGPL-3.0-only
#
# This file is provided WITHOUT ANY WARRANTY;
# without even the implied warranty of MERCHANTABILITY
# or FITNESS FOR A PARTICULAR PURPOSE.
"""Checks of the ops files that a typo would otherwise ship: run `python3 -m unittest discover -s extensions/aztec/ops/tests`."""

import importlib.machinery
import importlib.util
import pathlib
import re
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True  # the scripts have no .py suffix: keep their caches out of the tree

OPS = pathlib.Path(__file__).resolve().parents[1]
REPO = OPS.parents[2]


def load(script):
    loader = importlib.machinery.SourceFileLoader(script.replace("-", "_"), str(OPS / "bin" / script))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def variables(path):
    return re.findall(r"^#?\s*([A-Z][A-Z0-9_]+)=", path.read_text(), re.M)


class EnvTemplates(unittest.TestCase):
    def test_server_variables_are_fields_of_the_servers_config(self):
        # The config crate ignores variables it does not know, so a misspelled one would silently leave a default (and a budget or a
        # limit) in force.
        source = (REPO / "server/src/config.rs").read_text()
        fields = set(re.findall(r"^    pub (\w+):", source.split("pub struct Config {")[1].split("\n}\n")[0], re.M))
        known = {name.upper() for name in fields} | {"CRISP_BIND_ADDR", "RUST_LOG"}
        unknown = set(variables(OPS / "env/server.env.example")) - known
        self.assertEqual(unknown, set())

    def test_keeper_variables_are_read_by_the_keeper(self):
        source = (REPO / "extensions/aztec/keeper/src/config.ts").read_text()
        read = set(re.findall(r"\b([A-Z][A-Z0-9]+(?:_[A-Z0-9]+)+)\b", source))
        self.assertEqual(set(variables(OPS / "env/keeper.env.example")) - read - {"NODE_ENV"}, set())

    def test_the_cover_commitment_is_the_pinned_guest_avail_one(self):
        import json

        pinned = json.loads((REPO / "openvm-images.json").read_text())["guests"]["guest-avail"]["exe_commit"]
        self.assertIn(f"COVER_EXE_COMMIT={pinned}", (OPS / "env/server.env.example").read_text())

    def test_every_secret_the_loader_renders_has_a_variable_the_service_reads(self):
        secrets = load("crisp-signal-secrets")
        server = {name for name in variables(OPS / "env/server.env.example")}
        # Rendered from SSM, so never present in the static file.
        self.assertFalse(server & set(secrets.PROFILES["server"].values()))
        self.assertFalse(set(variables(OPS / "env/keeper.env.example")) & set(secrets.PROFILES["keeper"].values()))


class SecretsLoader(unittest.TestCase):
    secrets = load("crisp-signal-secrets")

    def test_a_missing_required_parameter_is_reported_by_name(self):
        lines, missing = self.secrets.render("keeper", {"relayer-l1-key": "0xabc"})
        self.assertEqual(lines, ["KEEPER_L1_PRIVATE_KEY=0xabc"])
        self.assertIn("drpc-aztec-url", missing)

    def test_systemd_profiles_refuse_values_that_systemd_would_rewrite(self):
        for value in ("a b", 'a"b', "a\\b", "a\nb"):
            with self.assertRaises(ValueError):
                self.secrets.render("keeper", {"relayer-l1-key": value})

    def test_the_server_profile_keeps_a_seed_phrase_whole(self):
        lines, _ = self.secrets.render("server", {"avail-seed": "word one two three"})
        self.assertIn("AVAIL_SEED=word one two three", lines)

    def test_a_placeholder_in_the_static_file_stops_the_start_but_a_comment_does_not(self):
        with tempfile.NamedTemporaryFile("w", suffix=".env") as file:
            file.write("# FEE_FPC_ADDRESS=PLACEHOLDER_X\nCHAIN_ID=1\n")
            file.flush()
            self.secrets.refuse_placeholders([file.name])
            file.write("FEE_FPC_ADDRESS=PLACEHOLDER_X\n")
            file.flush()
            with self.assertRaises(SystemExit):
                self.secrets.refuse_placeholders([file.name])


class Monitor(unittest.TestCase):
    monitor = load("crisp-signal-monitor")

    def test_ss58_decodes_to_the_public_key(self):
        # Substrate's well-known Alice account.
        key = self.monitor.ss58_public_key("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY")
        self.assertEqual(key.hex(), "d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d")

    def test_a_threshold_ranks_below_warn_then_below_crit(self):
        report = self.monitor.Report()
        report.below("x", 30, "u", 20, 5)
        report.below("x", 10, "u", 20, 5)
        report.below("x", 1, "u", 20, 5)
        self.assertEqual([level for level, _, _ in report.results], ["OK", "WARN", "CRIT"])


if __name__ == "__main__":
    unittest.main()
