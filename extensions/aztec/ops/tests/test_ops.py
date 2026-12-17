# SPDX-License-Identifier: LGPL-3.0-only
#
# This file is provided WITHOUT ANY WARRANTY;
# without even the implied warranty of MERCHANTABILITY
# or FITNESS FOR A PARTICULAR PURPOSE.
"""Checks of the ops files that a typo would otherwise ship: run `python3 -B -m unittest discover -s extensions/aztec/ops/tests`."""

import fnmatch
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
        for profile in ("server", "keeper", "monitor"):
            redacted = re.search(r"REDACT_ENV=(\S+)", (OPS / f"systemd/crisp-signal-{profile}.service").read_text()).group(1).split(",")
            self.assertEqual(set(secrets.PROFILES[profile].values()), set(redacted), profile)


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

    def test_the_firewall_denies_the_metadata_service_to_every_uid_but_root_the_operator_and_instance_connect(self):
        rules = (OPS / "firewall.nft").read_text()
        for family in ("ip daddr 169.254.169.254 meta l4proto tcp reject", "ip daddr 169.254.169.254 drop", "ip6 daddr fd00:ec2::254 drop"):
            self.assertRegex(rules, rf"meta skuid != \{{ 0, 109, 1000 \}} {re.escape(family)}")
        self.assertNotRegex(rules, r"skuid \{ 10")  # an allow-list of service uids would leave the next uid open

    def test_the_keepers_state_file_is_inside_the_directory_the_unit_makes_writable(self):
        unit = (OPS / "systemd/crisp-signal-keeper.service").read_text()
        directory = re.search(r"^StateDirectory=(\S+)", unit, re.M).group(1)
        state = re.search(r"^KEEPER_STATE_FILE=(\S+)", (OPS / "env/keeper.env.example").read_text(), re.M).group(1)
        self.assertTrue(state.startswith(f"/var/lib/{directory}/"), state)

    def test_the_server_hands_rounds_to_a_program_server_within_what_the_runner_is_told_to_accept(self):
        server = (OPS / "env/server.env.example").read_text()
        # The README tells the prover the same numbers: a mismatch would fail a round after its vote.
        readme = (OPS / "README.md").read_text()
        for name, value in (("PROGRAM_SERVER_MAX_REQUEST_BYTES", "3221225472"), ("PROGRAM_SERVER_TIMEOUT_SECONDS", "1800"), ("CALLBACK_LOOPBACK_ONLY", "true")):
            self.assertIn(f"{name}={value}", server)
        self.assertIn("OPENVM_MAX_REQUEST_BYTES=3221225472", readme)
        self.assertIn("OPENVM_BODY_TIMEOUT_SECS=1800", readme)
        self.assertIn("ALLOW_PRIVATE_CALLBACKS=1", readme)
        self.assertIn("AZTEC_PUBLIC_NODE_URL=https://aztec-mainnet.drpc.org", server)

    def test_the_readme_pins_the_image_by_digest(self):
        self.assertRegex((OPS / "README.md").read_text(), r"crisp-server@sha256:[0-9a-f]{64}")

    def test_the_caddy_site_is_an_allow_list_without_the_internal_routes(self):
        site = (OPS / "caddy/crisp-signal-api.caddy").read_text()
        public = re.search(r"@public path ([^\n]+)", site).group(1).split()
        self.assertEqual(
            public,
            ["/chain/*", "/voting/remote-input", "/voting/remote-input/*", "/availability/*", "/rounds/public-key", "/state/previous-ciphertext"],
        )
        # Every route a client calls is public, and the internal ones are not.
        for needed in ("/chain/rpc", "/voting/remote-input/fee-ticket", "/availability/cover-seal/1", "/rounds/public-key", "/state/previous-ciphertext"):
            self.assertTrue(any(fnmatch.fnmatchcase(needed, pattern) for pattern in public), needed)
        for internal in ("/state/add-result", "/rounds/request", "/voting/broadcast", "/state/all", "/rounds/current"):
            self.assertFalse(any(fnmatch.fnmatchcase(internal, pattern) for pattern in public), internal)
        self.assertRegex(site, r"handle \{\s+respond \"Not found\" 404")
        # The proxy block sits inside the allow-list match, so no other path reaches the server.
        self.assertLess(site.index("handle @public"), site.index("reverse_proxy"))
        self.assertLess(site.index("reverse_proxy"), site.index('respond "Not found"'))

    def test_the_caddy_site_removes_the_headers_the_server_trusts_over_x_forwarded_for(self):
        site = (OPS / "caddy/crisp-signal-api.caddy").read_text()
        self.assertIn("header_up -Forwarded", site)
        self.assertIn("output discard", site)
        self.assertIn("max_size 2MB", site)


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


SERVER_SRC = REPO / "server/src"
STRING = re.compile(r'"((?:[^"\\]|\\.)*)"', re.S)


def server_messages(macro):
    """(file, first format string) of every non-test `macro!(...)` call of the server, rendered the way the log prints it: Rust's `\\`
    line continuations joined, `{{`/`}}` unescaped and every `{placeholder}` replaced by a sample."""
    found = []
    for path in sorted(SERVER_SRC.rglob("*.rs")):
        text = path.read_text()
        tests = re.search(r"#\[cfg\(test\)\]\s*mod \w+", text)  # a test-only fn earlier in the file is not the end of the code
        text = text[: tests.start()] if tests else text
        for call in re.finditer(r"\b" + macro + r"!\(", text):
            depth, index = 1, call.end()
            while depth and index < len(text):
                if text[index] == '"':
                    index += 1
                    while text[index] != '"':
                        index += 2 if text[index] == "\\" else 1
                elif text[index] == "(":
                    depth += 1
                elif text[index] == ")":
                    depth -= 1
                index += 1
            literals = STRING.findall(text[call.end() : index - 1])
            if literals:
                raw = re.sub(r"\\\n\s*", "", literals[0])
                rendered = re.sub(r"\{[^{}]*\}", "7", raw.replace("{{", "\0").replace("}}", "\1")).replace("\0", "{").replace("\1", "}")
                found.append((str(path.relative_to(SERVER_SRC)), rendered))
    return found


def server_line(message):
    return f"[2026-12-17 15:56:12] [cover.rs:1] - {message}"


class ServerAlertLines(unittest.TestCase):
    monitor = load("crisp-signal-monitor")

    URGENT = [  # (a piece of the message as the server's source has it, whether the monitor must treat it as critical)
        ("remain to the compute deadline and the output is not staged", None),  # the warning (not critical) and the late one (critical)
        ("The round is lost unless it is staged now", True),
        ("The round is lost unless the posts land now", True),  # the gate: inputs not yet on Avail close to the compute deadline
        ("over PROGRAM_SERVER_MAX_REQUEST_BYTES", True),  # a round too big to hand to the program server (also a structured alert)
        ("A submitted seal was refused", False),
        ("staging it failed and is retried", False),
        ("The availability cover names", False),  # also behind "CRITICAL " and "PAGE " at the 80% and 100% levels
        ("ALERT: proving the availability cover failed", False),
        ("FATAL: no availability cover can be built now", True),
        ("accepted input(s) failed to post to Avail", True),
        ("cannot be computed until they are staged", True),
        ("Could not compute the round", True),
        ("The availability cover job failed", False),
        ("fails its checksum", False),
        ("ALERT fee tickets: round", False),
        ("restarting in", False),
    ]

    def matches(self, message):
        return bool(self.monitor.ALERT_LINE.search(server_line(message)))

    def test_every_urgent_message_of_the_server_source_is_forwarded_and_the_critical_ones_are_critical(self):
        messages = [message for macro in ("error", "warn", "format") for _, message in server_messages(macro)]
        for anchor, expected in self.URGENT:
            found = [message for message in messages if anchor.replace("(s)", "(s)") in message]
            self.assertTrue(found, f"the server no longer says {anchor!r}: update this test and the monitor's pattern together")
            for message in found:
                self.assertTrue(self.matches(message), message)
                critical = ("The round is lost" in message) if expected is None else expected
                self.assertEqual(bool(self.monitor.CRITICAL_LINE.search(message)), critical, message)

    def test_the_range_alert_prefixes_and_the_spent_budget_are_forwarded(self):
        for message in ("CRITICAL [e3_id=7] The availability cover names 820 VectorX range(s)", "PAGE [e3_id=7] The availability cover names 1,024", "Fee ticket budget spent: round 7"):
            self.assertTrue(self.matches(message), message)
        self.assertTrue(self.monitor.CRITICAL_LINE.search("CRITICAL [e3_id=7] x"))

    def test_every_error_of_the_servers_operations_is_forwarded_or_listed_as_not_urgent(self):
        # `error!` has no level in the log, so a new one that nothing matches would reach nobody. Per-request failures (routes/, rpc.rs)
        # are the callers' 5xx, not the operator's; the rest below was read and judged not urgent.
        not_urgent = (
            "Error checking E3 Program enabled", "Could not read the availability covers", "Fee tickets: ", "CRISP deadline pass failed",
            "Deferred CRISP round activation failed", "Could not restore CRISP deadline callbacks", "Failed to release compute claim",
            "Could not read the previous log-index", "Could not record log coverage", "Could not record the log-index",
            "Could not read the head to pin the index start", "The upload of the output of the E3 was refused",
        )
        for file, message in server_messages("error"):
            if file.startswith(("server/routes/", "server/rpc.rs")) or file == "server/alerts.rs":  # alerts.rs writes the structured line itself
                continue
            if re.fullmatch(r"(\[e3_id=7\] )?7", message):  # `error!("{message}")` of a string built by `format!`: the anchors above cover those
                continue
            self.assertTrue(self.matches(message) or any(known in message for known in not_urgent), f"{file}: {message!r} reaches nobody")

    def test_two_rounds_with_the_same_alert_are_two_alerts_and_a_critical_one_repeats_sooner(self):
        monitor = self.monitor
        self.assertNotEqual(monitor.repeat_key("[e3_id=7] FATAL: no availability cover can be built now: 5 ranges"), monitor.repeat_key("[e3_id=8] FATAL: no availability cover can be built now: 5 ranges"))
        self.assertEqual(monitor.repeat_key("[e3_id=7] 100 s remain to the compute deadline"), monitor.repeat_key("[e3_id=7] 90 s remain to the compute deadline"))

    def test_the_monitor_forwards_critical_lines_every_hour_and_the_rest_every_six(self):
        directory = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(directory))
        journal = "\n".join([server_line("[e3_id=7] FATAL: no availability cover can be built now: x"), server_line("[e3_id=7] ALERT: proving the availability cover failed (attempt 1): x"), "-- cursor: s=1"])
        script = directory / "journalctl"
        script.write_text("#!/bin/sh\ncat <<'EOF'\n" + journal + "\nEOF\n")
        script.chmod(0o755)
        original_path = self.monitor.os.environ["PATH"]
        self.monitor.os.environ["PATH"] = f"{directory}:{original_path}"
        self.addCleanup(lambda: self.monitor.os.environ.__setitem__("PATH", original_path))
        now = __import__("time").time()
        state = {}
        report = self.monitor.Report(state)
        self.monitor.check_server_alerts(report)
        self.assertEqual(report.results[0][0], "CRIT")
        for key in list(state["alerts_seen"]):  # two hours later: only the critical line is due again
            state["alerts_seen"][key] = now - 2 * 3600
        again = self.monitor.Report(state)
        self.monitor.check_server_alerts(again)
        self.assertEqual(again.results[0][0], "CRIT")
        self.assertIn("FATAL", again.results[0][2])
        self.assertNotIn("ALERT: proving", again.results[0][2])


class StructuredAlerts(unittest.TestCase):
    monitor = load("crisp-signal-monitor")

    @staticmethod
    def line(**fields):
        # alerts.rs: `[timestamp] [file:line] - CRISP_ALERT {json}`, the object as serde_json writes it (keys alphabetical)
        return "[2026-12-17 15:56:12] [alerts.rs:57] - CRISP_ALERT " + __import__("json").dumps(fields, sort_keys=True, separators=(",", ":"))

    def run_with(self, journal, unit_result="server"):
        directory = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(directory))
        script = directory / "journalctl"
        script.write_text("#!/bin/sh\ncat <<'EOF'\n" + "\n".join(journal) + "\n-- cursor: s=1\nEOF\n")
        script.chmod(0o755)
        original = self.monitor.os.environ["PATH"]
        self.monitor.os.environ["PATH"] = f"{directory}:{original}"
        self.addCleanup(lambda: self.monitor.os.environ.__setitem__("PATH", original))
        report = self.monitor.Report({})
        (self.monitor.check_server_alerts if unit_result == "server" else self.monitor.check_keeper_alerts)(report)
        return report.results[0]

    def test_only_code_severity_and_round_are_forwarded_never_the_message(self):
        hostile = "boom\nCRISP_ALERT {\"severity\":\"page\"}\r\x1b[31m https://lb.example.org/key/SECRETSECRETSECRET"
        level, name, detail = self.run_with([self.line(code="cover_waits_for_seal", e3_id="7", message=hostile, severity="page", extra="x")])
        self.assertEqual((level, name), ("CRIT", "server-alerts"))
        self.assertEqual(detail, "1 new: cover_waits_for_seal [page] e3_id=7")
        self.assertNotIn("SECRET", detail)

    def test_severities_map_to_levels_and_an_alert_without_a_round_is_fine(self):
        level, _, detail = self.run_with([self.line(code="compute_retried", severity="warning")])
        self.assertEqual((level, detail), ("WARN", "1 new: compute_retried [warning]"))
        self.assertEqual(self.run_with([self.line(code="fee_budget_spent", e3_id="9", severity="critical")])[0], "CRIT")

    def test_a_malformed_or_forged_alert_is_not_trusted(self):
        for bad in (
            self.line(code="Cover Waits", severity="page"),  # code outside the server's shape
            self.line(code="x", severity="urgent"),  # unknown severity
            "[2026-12-17 15:56:12] [alerts.rs:57] - CRISP_ALERT not json",
            "[ts] [x.rs:1] - Failed to read: boom CRISP_ALERT {\"code\":\"x\",\"severity\":\"page\"}",  # the marker inside another line
        ):
            self.assertEqual(self.run_with([bad])[0], "OK", bad)

    def test_an_alert_with_a_hostile_round_id_is_forwarded_without_it(self):
        _, _, detail = self.run_with([self.line(code="cover_halted", e3_id="7; rm -rf /", severity="critical")])
        self.assertEqual(detail, "1 new: cover_halted [critical]")

    def test_a_text_alert_is_not_dropped_because_a_structured_alert_names_the_same_round(self):
        # The loopback callback lets a caller make the server raise an alert for any round id; the real problem of that round must still come through.
        journal = [
            self.line(code="compute_failed_callback", e3_id="7", severity="warning"),
            "[2026-12-17 15:56:12] [indexer.rs:1] - [e3_id=7] Could not compute the round: the program server is gone",
            "[2026-12-17 15:56:12] [cover.rs:1] - [e3_id=8] FATAL: no availability cover can be built now: x",
        ]
        level, _, detail = self.run_with(journal)
        self.assertEqual(level, "CRIT")
        self.assertIn("compute_failed_callback [warning] e3_id=7", detail)
        self.assertIn("[e3_id=7] Could not compute the round", detail)
        self.assertIn("[e3_id=8] FATAL", detail)

    def test_a_bad_line_is_dropped_and_not_the_batch(self):
        deep = "[2026-12-17 15:56:12] [alerts.rs:57] - CRISP_ALERT " + "[" * 200000
        deeper_object = "[2026-12-17 15:56:12] [alerts.rs:57] - CRISP_ALERT " + '{"code":"x","severity":"page","e3_id":' + "[" * 200000 + "]" * 200000 + "}"
        for bad in (
            self.line(code="cover_halted", severity=["page"]),  # a list is not hashable
            self.line(code=["x"], severity="page"),
            deeper_object,
            "[2026-12-17 15:56:12] [alerts.rs:57] - CRISP_ALERT [1,2]",  # JSON, but not an object
        ):
            level, _, detail = self.run_with([bad, self.line(code="cover_halted", e3_id="7", severity="page")])
            self.assertEqual((level, detail), ("CRIT", "1 new: cover_halted [page] e3_id=7"), bad[:80])
        self.assertIn("cover_halted [page] e3_id=7", self.run_with([deep, self.line(code="cover_halted", e3_id="7", severity="page")])[2])

    def test_a_line_that_journald_split_is_a_generic_alert_without_its_content(self):
        split = "[2026-12-17 15:56:12] [alerts.rs:57] - CRISP_ALERT {\"code\":\"cover_halted\",\"e3_id\":\"7\",\"message\":\"" + "A" * 100
        level, _, detail = self.run_with([split])
        self.assertEqual(level, "WARN")
        self.assertIn("unparsed CRISP_ALERT line", detail)
        self.assertNotIn("AAAA", detail)

    def test_the_codes_the_server_raises_have_the_shape_the_monitor_accepts(self):
        raised = set()
        for path in SERVER_SRC.rglob("*.rs"):
            text = path.read_text()
            for call in re.finditer(r"alerts::raise\(\s*[\w:]+,\s*\"([^\"]+)\"", text):
                raised.add(call.group(1))
        self.assertTrue(raised)
        for code in raised:
            self.assertRegex(code, self.monitor.ALERT_CODE.pattern)

    def test_the_keepers_alert_lines_are_forwarded_with_their_text(self):
        level, name, detail = self.run_with(
            ["2026-12-17T15:56:12.000Z ALERT Round 7: closeRound has been due for 2400s", "2026-12-17T15:56:13.000Z Round 7: nothing due"], unit_result="keeper"
        )
        self.assertEqual((level, name), ("WARN", "keeper-alerts"))
        self.assertEqual(detail, "1 new: ALERT Round 7: closeRound has been due for 2400s")


class MonitorChecks(unittest.TestCase):
    monitor = load("crisp-signal-monitor")

    def patched(self, **replacements):
        originals = {name: getattr(self.monitor, name) for name in replacements}
        for name, value in replacements.items():
            setattr(self.monitor, name, value)
        self.addCleanup(lambda: [setattr(self.monitor, name, value) for name, value in originals.items()])

    def fake_journalctl(self, output, status=0):
        directory = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(directory))
        script = directory / "journalctl"
        script.write_text("#!/bin/sh\ncat <<'EOF'\n" + output + "\nEOF\nexit " + str(status) + "\n")
        script.chmod(0o755)
        original = self.monitor.os.environ.get("PATH", "")
        self.monitor.os.environ["PATH"] = f"{directory}:{original}"
        self.addCleanup(lambda: self.monitor.os.environ.__setitem__("PATH", original))

    LOG = "\n".join(
        [
            "[2026-12-17 15:56:12] [indexer.rs:862] - ON BLOCK: 26651097:1797522971",
            "[2026-12-17 15:56:13] [mod.rs:1089] - ALERT fee tickets: round 7, Census: counts differ; check FEE_CENSUS_COUNT_SLOT",
            "[2026-12-17 15:56:14] [cover.rs:1205] - PAGE the cover names 1,024 VectorX ranges",
            "[2026-12-17 15:56:15] [cover.rs:1380] - [e3_id=7] FATAL: no availability cover will be proved now: ranges",
            "[2026-12-17 15:56:16] [mod.rs:900] - Fee ticket budget spent: round 7",
            "[2026-12-17 15:56:17] [x.rs:1] - a user note mentioning nothing special",
            "-- cursor: s=abc;i=1",
        ]
    )

    def test_the_servers_alert_lines_are_forwarded_once_and_the_rest_is_ignored(self):
        self.fake_journalctl(self.LOG)
        report = self.monitor.Report({})
        self.monitor.check_server_alerts(report)
        (level, name, detail), = report.results
        self.assertEqual((level, name), ("CRIT", "server-alerts"))  # a PAGE or FATAL line is critical
        for expected in ("ALERT fee tickets: round 7", "PAGE the cover names", "FATAL: no availability cover", "Fee ticket budget spent"):
            self.assertIn(expected, detail)
        self.assertNotIn("ON BLOCK", detail)
        self.assertNotIn("a user note", detail)
        self.assertEqual(report.state["journal"]["crisp-signal-server"]["cursor"], "s=abc;i=1")
        # the same alert again (the digits differ) is not news inside the repeat window
        again = self.monitor.Report(report.state)
        self.monitor.check_server_alerts(again)
        self.assertEqual(again.results[0][0], "OK")

    def test_an_alert_the_webhook_did_not_take_is_found_again_next_run(self):
        self.fake_journalctl(self.LOG)
        state = {"journal": {"crisp-signal-server": {"cursor": "s=old", "since": 5}}}
        report = self.monitor.Report(state)
        self.monitor.check_server_alerts(report)
        self.monitor.os.environ["ALERT_WEBHOOK_URL"] = "http://127.0.0.1:1/hook"
        self.addCleanup(lambda: self.monitor.os.environ.pop("ALERT_WEBHOOK_URL", None))
        self.monitor.notify(report.results, state)
        self.assertEqual(state["journal"]["crisp-signal-server"], {"cursor": "s=old", "since": 5})
        self.assertEqual(state.get("alerts_seen"), {})

    def test_before_the_unit_has_logged_anything_the_next_run_still_starts_from_the_last_one(self):
        self.fake_journalctl("")  # no cursor line: an empty journal
        report = self.monitor.Report({"journal": {"crisp-signal-server": {"since": 1_000}}})
        self.monitor.check_server_alerts(report)
        positions = report.state["journal"]["crisp-signal-server"]
        self.assertNotIn("cursor", positions)
        self.assertGreater(positions["since"], 1_000)  # the window moves, so the next run reads from here

    def test_vectorx_is_critical_when_frozen_changed_or_far_behind(self):
        answers = {"vectorx": "0x" + "0" * 24 + "02993cdc11213985b9b13224f3af289f03bf298d", "frozen": "0x" + "0" * 64, "latest": hex(3_867_520)}

        def call(to, selector):
            return {self.monitor.SELECTOR_VECTORX: answers["vectorx"], self.monitor.SELECTOR_FROZEN: answers["frozen"], self.monitor.SELECTOR_LATEST_BLOCK: answers["latest"]}[selector]

        def rpc(url, method, params, timeout=15):
            return {"chain_getFinalizedHead": "0xhead", "chain_getHeader": {"number": hex(3_867_680)}}[method]

        implementation = {"0x02993cdc11213985b9b13224f3af289f03bf298d": "0xc6217f1549cab6f22ac4ac56d42e6c248731a33d", "0x054fd961708d8e2b9c10a63f6157c74458889f0a": "0x737539737b44493f65c17eafe165197b6410d254"}
        self.patched(l1_call=call, rpc=rpc, l1_implementation=lambda proxy: implementation[proxy.lower()])
        self.monitor.os.environ.update(VECTORX_IMPL="0xc6217f1549cab6f22ac4ac56d42e6c248731a33d", BRIDGE_IMPL="0x737539737b44493f65c17eafe165197b6410d254")
        self.addCleanup(lambda: [self.monitor.os.environ.pop(name, None) for name in ("VECTORX_IMPL", "BRIDGE_IMPL")])

        def run():
            report = self.monitor.Report()
            self.monitor.check_vectorx(report)
            return {name: level for level, name, _ in report.results}

        self.assertEqual(set(run().values()), {"OK"})
        answers["frozen"] = "0x" + "0" * 63 + "1"
        self.assertEqual(run()["vectorx-frozen"], "CRIT")
        answers["frozen"] = "0x" + "0" * 64
        implementation["0x02993cdc11213985b9b13224f3af289f03bf298d"] = "0x" + "1" * 40
        self.assertEqual(run()["vectorx-implementation"], "CRIT")
        implementation["0x02993cdc11213985b9b13224f3af289f03bf298d"] = "0xc6217f1549cab6f22ac4ac56d42e6c248731a33d"
        answers["latest"] = hex(3_867_680 - 2_000)
        self.assertEqual(run()["vectorx-lag"], "CRIT")

    def test_a_cover_that_waits_for_its_seal_escalates_and_a_halted_one_is_critical(self):
        now = __import__("time").time()
        views = {"1": {"cover": "awaiting_seal"}, "2": {"cover": "halted", "detail": "the inputs are not a tree of the root"}, "3": {"cover": "ready"}}
        self.patched(server_json=lambda path, body=None, timeout=15: [{"round_id": r, "end_time": now - 3600} for r in views] if path == "/state/all" else views[path.rsplit("/", 1)[1]])

        def run(waited_hours):
            report = self.monitor.Report({"seal_since": {"1": now - waited_hours * 3600}})
            report.active["crisp-signal-server"] = True
            self.monitor.check_covers(report)
            return {name: level for level, name, _ in report.results}

        self.assertEqual(run(1), {"cover-1": "OK", "cover-2": "CRIT", "cover-3": "OK"})
        self.assertEqual(run(7)["cover-1"], "WARN")
        self.assertEqual(run(25)["cover-1"], "CRIT")

    def test_a_cover_that_is_not_ready_escalates_with_the_time_left_to_the_compute_deadline(self):
        now = __import__("time").time()
        window = 7 * 86400

        def run(hours_left, cover="tracking"):
            ends = now + hours_left * 3600 - window
            self.patched(server_json=lambda path, body=None, timeout=15: [{"round_id": "1", "end_time": ends}] if path == "/state/all" else {"cover": cover})
            report = self.monitor.Report({})
            report.active["crisp-signal-server"] = True
            self.monitor.check_covers(report)
            return report.results[0][0]

        self.assertEqual(run(100), "OK")
        self.assertEqual(run(40), "WARN")
        self.assertEqual(run(4), "CRIT")
        self.assertEqual(run(-3), "CRIT")  # past the deadline and still not covered: the round may be lost
        self.assertEqual(run(4, cover="ready"), "OK")
        self.assertEqual(run(-30), "OK")  # a day past the deadline the round is history: no reading at all, no alert

    def test_the_cover_reads_stop_inside_their_budget(self):
        now = __import__("time").time()
        calls = []

        def slow(path, body=None, timeout=15):
            if path == "/state/all":
                return [{"round_id": str(n), "end_time": now - 3600} for n in range(20)]
            calls.append(timeout)
            __import__("time").sleep(0.2)
            return {"cover": "tracking"}

        self.patched(server_json=slow)
        self.monitor.os.environ["COVER_READ_BUDGET_SECONDS"] = "0.5"
        self.addCleanup(lambda: self.monitor.os.environ.pop("COVER_READ_BUDGET_SECONDS", None))
        report = self.monitor.Report({})
        report.active["crisp-signal-server"] = True
        self.monitor.check_covers(report)
        self.assertLess(len(calls), 20)
        self.assertTrue(all(timeout <= 5 for timeout in calls))
        self.assertEqual(report.results[-1][:2], ("WARN", "covers"))

    def test_the_aztec_proven_lag_is_read_from_the_chain_tips(self):
        tips = {"proposed": {"number": 95_019}, "proven": {"block": {"number": 94_993}}}
        self.patched(rpc=lambda url, method, params, timeout=15: tips)
        self.monitor.os.environ["AZTEC_NODE_URL"] = "http://node"
        self.addCleanup(lambda: self.monitor.os.environ.pop("AZTEC_NODE_URL", None))
        report = self.monitor.Report()
        self.monitor.check_aztec_proof_lag(report)
        tips["proven"]["block"]["number"] = 95_019 - 400
        self.monitor.check_aztec_proof_lag(report)
        self.assertEqual([level for level, _, _ in report.results], ["OK", "CRIT"])


class Redact(unittest.TestCase):
    redact = load("crisp-signal-redact")

    KEY = "Q1w2E3r4T5y6U7i8O9p0aSdFgHjK"
    HOST_KEY = "k9f3a7c1e5b2d8046a1f"
    HEX = "ab12" * 16
    SEED = "legal winner thank year wave sausage worth useful legal winner thank yellow"
    URLS = {
        "path": f"https://lb.example.org/aztec-mainnet/{KEY}",
        "query": f"https://rpc.example.org/v2?apikey={KEY}&network=mainnet",
        "host": f"https://{HOST_KEY}.rpc.example.org/v1",
    }

    def environment(self, **extra):
        return {
            "REDACT_ENV": "PATH_URL,QUERY_URL,HOST_URL,PRIVATE_KEY,AVAIL_SEED",
            "PATH_URL": self.URLS["path"],
            "QUERY_URL": self.URLS["query"],
            "HOST_URL": self.URLS["host"],
            "PRIVATE_KEY": "0x" + self.HEX,
            "AVAIL_SEED": self.SEED,
            **extra,
        }

    def leaks(self, line):
        secrets = self.redact.secrets_of(self.environment())
        cleaned = self.redact.scrub(line, secrets)
        marks = (self.KEY, self.HOST_KEY, self.HEX, self.HEX.upper(), "sausage", "worth useful", "wave sausage")
        return cleaned, [mark for mark in marks if mark.lower() in cleaned.lower()]

    def test_every_form_of_a_secret_that_the_auditor_found_leaking_is_redacted(self):
        quote = __import__("urllib.parse", fromlist=["quote"]).quote
        lines = [
            f"error sending request for url ({self.URLS['path']})",  # 1 path key, caught before
            f"error sending request for url ({self.URLS['query']})",  # 2 key in a query
            f"apikey={self.KEY}",  # 3 the pair printed alone
            f"rejected key {self.KEY}",  # 4 the key value alone
            f"https://rpc.example.org/v2?network=mainnet&apikey={self.KEY}",  # 5 query reordered
            f"GET {quote(self.URLS['query'], safe='')} failed",  # 6 percent-encoded URL
            f"apikey%3D{quote(self.KEY, safe='')}",  # 7 percent-encoded pair
            f"connect ECONNREFUSED {self.HOST_KEY}.rpc.example.org:443",  # 8 key in a host name
            f"signer 0x{self.HEX} ready",  # 9 private key
            f"signer {self.HEX} ready",  # 10 without 0x
            f"signer 0X{self.HEX.upper()[:64]} ready",  # 11 upper case, upper prefix
            f"mnemonic {self.SEED}",  # 12 seed
            "seed words: wave sausage worth useful legal",  # 13 part of a seed
            '["thank","year","wave","sausage"]',  # 14 words as a JSON array
            '{"url":"https:\\/\\/lb.example.org\\/aztec-mainnet\\/' + self.KEY + '"}',  # 15 JSON-escaped
        ]
        for line in lines:
            cleaned, leaked = self.leaks(line)
            self.assertEqual(leaked, [], f"{line!r} -> {cleaned!r}")

    def test_public_parts_of_a_provider_url_stay_readable(self):
        cleaned, _ = self.leaks("calling rpc.example.org network=mainnet on aztec-mainnet then eth-mainnet")
        self.assertEqual(cleaned, "calling rpc.example.org network=mainnet on aztec-mainnet then eth-mainnet")

    def test_a_region_or_network_name_in_a_provider_url_is_not_a_needle(self):
        secrets = self.redact.secrets_of(
            {"REDACT_ENV": "U", "U": f"https://rpc.us-east-1.example.org/eth-mainnet-2/v2/{self.KEY}?region=us-east-1&network=mainnet-2024"}
        )
        line = "calling rpc.us-east-1.example.org in us-east-1 on eth-mainnet-2 (network=mainnet-2024)"
        self.assertEqual(self.redact.scrub(line, secrets), line)
        self.assertNotIn(self.KEY, self.redact.scrub(f"key {self.KEY}", secrets))

    def test_a_seed_word_alone_or_two_in_a_row_is_ordinary_text(self):
        self.assertEqual(self.leaks("the legal winner of the poll")[0], "the legal winner of the poll")

    def test_a_provider_url_and_its_key_are_replaced_wherever_they_appear(self):
        secrets = self.redact.secrets_of(self.environment())
        for line in (f"url ({self.URLS['path']})", f"path /aztec-mainnet/{self.KEY} failed", f"{self.URLS['path']}/"):
            cleaned = self.redact.scrub(line, secrets)
            self.assertNotIn(self.KEY, cleaned)
            self.assertIn("<PATH_URL>", cleaned)

    def test_a_short_value_is_left_alone_so_that_it_cannot_mangle_the_log(self):
        secrets = self.redact.secrets_of({"REDACT_ENV": "AZTEC_NODE_URL", "AZTEC_NODE_URL": "http://x"})
        self.assertEqual(self.redact.scrub("calling http://x now", secrets), "calling http://x now")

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
            env={"REDACT_ENV": "AZTEC_NODE_URL", "AZTEC_NODE_URL": url, "PATH": "/usr/bin:/bin"},
            capture_output=True,
            text=True,
        )
        self.assertEqual((done.returncode, done.stdout, done.stderr), (3, "<AZTEC_NODE_URL>\n", "e <AZTEC_NODE_URL>\n"))


if __name__ == "__main__":
    unittest.main()
