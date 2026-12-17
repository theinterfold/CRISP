# SPDX-License-Identifier: LGPL-3.0-only
#
# This file is provided WITHOUT ANY WARRANTY;
# without even the implied warranty of MERCHANTABILITY
# or FITNESS FOR A PARTICULAR PURPOSE.
"""Checks of the ops files that a typo would otherwise ship: run `python3 -B -m unittest discover -s extensions/aztec/ops/tests`."""

import importlib.machinery
import importlib.util
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

OPS = pathlib.Path(__file__).resolve().parents[1]
REPO = OPS.parents[2]


def load(script):
    sys.dont_write_bytecode = True  # the scripts have no .py suffix: keep their caches out of the tree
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

    def test_a_secret_is_never_in_a_static_env_file(self):
        secrets = load("crisp-signal-secrets")
        for profile in ("server", "keeper", "monitor"):
            static = set(variables(OPS / f"env/{profile}.env.example"))
            self.assertFalse(static & set(secrets.PROFILES[profile].values()), profile)

    def test_the_unit_redacts_every_variable_the_loader_renders(self):
        secrets = load("crisp-signal-secrets")
        for profile in ("server", "keeper"):
            redacted = re.search(r"REDACT_ENV=(\S+)", (OPS / f"systemd/crisp-signal-{profile}.service").read_text()).group(1).split(",")
            self.assertEqual(set(secrets.PROFILES[profile].values()) - set(redacted), set(), profile)


class Units(unittest.TestCase):
    def test_the_secrets_file_is_an_optional_environment_file(self):
        # systemd loads EnvironmentFile= before every command, ExecStartPre included, and the loader creates the file in
        # ExecStartPre: a required one fails the start with "Failed to load environment files".
        for unit in (OPS / "systemd").glob("crisp-signal-*.service"):
            for line in unit.read_text().splitlines():
                if line.startswith("EnvironmentFile=") and "/run/" in line and not line.startswith("EnvironmentFile=-"):
                    self.fail(f"{unit.name}: {line} must start with EnvironmentFile=-")

    def test_services_do_not_start_without_the_metadata_firewall(self):
        for name in ("server", "keeper", "monitor"):
            text = (OPS / f"systemd/crisp-signal-{name}.service").read_text()
            self.assertIn("Requires=crisp-signal-firewall.service", text, name)
            self.assertIn("After=network-online.target crisp-signal-firewall.service", text, name)

    def test_the_firewall_covers_the_uids_that_the_install_steps_create(self):
        rules, readme = (OPS / "firewall.nft").read_text(), (OPS / "README.md").read_text()
        self.assertIn("crisp-signal:10420 crisp-signal-keeper:10421 crisp-signal-tunnel:10422", readme)
        # The service uids, and the tunnel's: it reaches the metadata service otherwise.
        self.assertRegex(rules, r"skuid \{ 10420, 10421, 10422 \} ip daddr 169\.254\.169\.254")

    def test_the_readme_pins_the_image_by_digest(self):
        self.assertRegex((OPS / "README.md").read_text(), r"crisp-server@sha256:[0-9a-f]{64}")

    def test_the_caddy_site_removes_the_headers_the_server_trusts_over_x_forwarded_for(self):
        site = (OPS / "caddy/crisp-signal-api.caddy").read_text()
        self.assertIn("header_up -Forwarded", site)
        self.assertIn("output discard", site)


class SecretsLoader(unittest.TestCase):
    secrets = load("crisp-signal-secrets")

    def test_a_missing_required_parameter_is_reported_by_name(self):
        lines, missing = self.secrets.render("keeper", {"relayer-l1-key": "0xabc"})
        self.assertEqual(lines, ["KEEPER_L1_PRIVATE_KEY=0xabc"])
        self.assertIn("drpc-aztec-url", missing)

    def test_values_that_systemd_would_rewrite_are_refused(self):
        for value in ('a"b', "a'b", "a\\b", "a\nb", "a\tb"):
            with self.assertRaises(ValueError):
                self.secrets.render("keeper", {"relayer-l1-key": value})

    def test_a_seed_phrase_keeps_its_spaces(self):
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

    def test_a_restart_warns_once_and_a_later_quiet_run_does_not(self):
        report = self.monitor.Report({"restarts": {"crisp-signal-server": 3, "crisp-signal-keeper": 0}})
        shown = {"crisp-signal-server": "5", "crisp-signal-keeper": "0"}
        original = self.monitor.systemctl
        self.monitor.systemctl = lambda *args: "active" if args[0] == "is-active" else shown[args[1].removesuffix(".service")]
        try:
            self.monitor.check_units(report)
            self.monitor.check_units(report)
        finally:
            self.monitor.systemctl = original
        levels = [(name, level) for level, name, _ in report.results if name == "crisp-signal-server"]
        self.assertEqual(levels, [("crisp-signal-server", "WARN"), ("crisp-signal-server", "OK")])

    def test_a_failed_node_check_never_puts_node_text_in_the_alert_detail(self):
        # aztec.js errors name the node URL, key included; the webhook gets `node exited N` and nothing else.
        with tempfile.TemporaryDirectory() as directory:
            fake = pathlib.Path(directory) / "node"
            fake.write_text("#!/bin/sh\necho 'Error while retrying request to https://lb.example.org/key/SECRETSECRETSECRET' >&2\nexit 7\n")
            fake.chmod(0o755)
            old = dict(self.monitor.os.environ)
            self.monitor.os.environ.update(NODE_BIN=str(fake), KEEPER_AZTEC_ADDRESS="0x01")
            self.monitor.os.environ.pop("FPC_ADDRESS", None)
            report = self.monitor.Report()
            try:
                report.guarded("fee-juice", lambda: self.monitor.check_fee_juice(report))
            finally:
                self.monitor.os.environ.clear()
                self.monitor.os.environ.update(old)
        details = " ".join(detail for _, _, detail in report.results)
        self.assertIn("node exited 7", details)
        self.assertNotIn("SECRET", details)
        self.assertNotIn("example.org", details)

    def test_an_unexpected_exception_is_reported_by_its_type_only(self):
        report = self.monitor.Report()

        def check():
            raise OSError("failed for url https://lb.example.org/key/SECRETSECRETSECRET")

        report.guarded("x", check)
        self.assertEqual(report.results, [("WARN", "x", "could not be read: OSError")])

    def test_a_threshold_ranks_below_warn_then_below_crit(self):
        report = self.monitor.Report()
        report.below("x", 30, "u", 20, 5)
        report.below("x", 10, "u", 20, 5)
        report.below("x", 1, "u", 20, 5)
        self.assertEqual([level for level, _, _ in report.results], ["OK", "WARN", "CRIT"])


class Redact(unittest.TestCase):
    redact = load("crisp-signal-redact")

    def environment(self, **extra):
        return {"REDACT_ENV": "AZTEC_NODE_URL,AVAIL_SEED", **extra}

    def test_a_provider_url_and_its_key_are_replaced_wherever_they_appear(self):
        url = "https://lb.example.org/aztec-mainnet/0123456789abcdef0123456789abcdef"
        secrets = self.redact.secrets_of(self.environment(AZTEC_NODE_URL=url))
        for line in (f"error sending request for url ({url})", "path /aztec-mainnet/0123456789abcdef0123456789abcdef failed", f"{url}/"):
            cleaned = self.redact.scrub(line, secrets)
            self.assertNotIn("0123456789abcdef", cleaned)
            self.assertIn("<AZTEC_NODE_URL>", cleaned)

    def test_a_seed_phrase_is_replaced_whole_and_ordinary_words_are_not(self):
        seed = "legal winner thank year wave sausage worth useful legal winner thank yellow"
        secrets = self.redact.secrets_of(self.environment(AVAIL_SEED=seed))
        self.assertEqual(self.redact.scrub(f"signer {seed} ready", secrets), "signer <AVAIL_SEED> ready")
        self.assertEqual(self.redact.scrub("legal winner", secrets), "legal winner")

    def test_a_short_value_is_left_alone_so_that_it_cannot_mangle_the_log(self):
        self.assertEqual(self.redact.secrets_of(self.environment(AZTEC_NODE_URL="http://x")), [])

    def test_a_dead_sink_does_not_block_the_child(self):
        # A child that writes more than a pipe holds must still finish when the wrapper's own output goes nowhere.
        script = "import sys; [print('x' * 1000) for _ in range(5000)]; sys.exit(4)"
        wrapper = subprocess.Popen(
            [sys.executable, "-B", str(OPS / "bin/crisp-signal-redact"), sys.executable, "-c", script],
            env={"PATH": "/usr/bin:/bin"},
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        wrapper.stdout.close()  # nobody reads: every write of the wrapper fails
        self.assertEqual(wrapper.wait(timeout=30), 4)

    def test_a_signal_before_the_child_exists_still_reaches_it(self):
        import io
        import signal as signal_module

        sent, handlers = [], {}

        class Child:
            stdout, stderr = io.BytesIO(), io.BytesIO()

            def send_signal(self, number):
                sent.append(number)

            def wait(self):
                return 0

        def start_child(*_args, **_kwargs):
            handlers[signal_module.SIGTERM](signal_module.SIGTERM, None)  # arrives while the child is being started
            return Child()

        real_signal, real_popen = self.redact.signal.signal, self.redact.subprocess.Popen
        self.redact.signal.signal = lambda number, handler: handlers.__setitem__(number, handler)
        self.redact.subprocess.Popen = start_child
        try:
            self.assertEqual(self.redact.main(["true"]), 0)
        finally:
            self.redact.signal.signal, self.redact.subprocess.Popen = real_signal, real_popen
        self.assertEqual(sent, [signal_module.SIGTERM])

    def test_the_command_runs_with_its_streams_kept_apart_and_its_status_returned(self):
        script = "import os, sys; print(os.environ['AZTEC_NODE_URL']); print('e ' + os.environ['AZTEC_NODE_URL'], file=sys.stderr); sys.exit(3)"
        url = "https://lb.example.org/key/0123456789abcdef0123456789abcdef"
        done = subprocess.run(
            [sys.executable, "-B", str(OPS / "bin/crisp-signal-redact"), sys.executable, "-c", script],
            env={**self.environment(AZTEC_NODE_URL=url), "PATH": "/usr/bin:/bin"},
            capture_output=True,
            text=True,
        )
        self.assertEqual((done.returncode, done.stdout, done.stderr), (3, "<AZTEC_NODE_URL>\n", "e <AZTEC_NODE_URL>\n"))


if __name__ == "__main__":
    unittest.main()
