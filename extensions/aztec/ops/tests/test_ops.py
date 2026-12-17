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

    def test_the_firewall_denies_the_metadata_service_to_every_uid_but_root_and_the_operator(self):
        rules = (OPS / "firewall.nft").read_text()
        for family in ("ip daddr 169.254.169.254 meta l4proto tcp reject", "ip daddr 169.254.169.254 drop", "ip6 daddr fd00:ec2::254 drop"):
            self.assertRegex(rules, rf"meta skuid != \{{ 0, 1000 \}} {re.escape(family)}")
        self.assertNotRegex(rules, r"skuid \{ 10")  # an allow-list of service uids would leave the next uid open

    def test_the_readme_pins_the_image_by_digest(self):
        self.assertRegex((OPS / "README.md").read_text(), r"crisp-server@sha256:[0-9a-f]{64}")

    def test_the_caddy_site_is_an_allow_list_without_the_internal_routes(self):
        site = (OPS / "caddy/crisp-signal-api.caddy").read_text()
        public = re.search(r"@public path ([^\n]+)", site).group(1).split()
        self.assertEqual(public, ["/chain/*", "/voting/remote-input", "/voting/remote-input/*", "/availability/*"])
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
        self.assertEqual(report.state["journal_cursor"], "s=abc;i=1")
        # the same alert again (the digits differ) is not news inside the repeat window
        again = self.monitor.Report(report.state)
        self.monitor.check_server_alerts(again)
        self.assertEqual(again.results[0][0], "OK")

    def test_an_alert_the_webhook_did_not_take_is_found_again_next_run(self):
        self.fake_journalctl(self.LOG)
        state = {"journal_cursor": "s=old"}
        report = self.monitor.Report(state)
        self.monitor.check_server_alerts(report)
        self.monitor.os.environ["ALERT_WEBHOOK_URL"] = "http://127.0.0.1:1/hook"
        self.addCleanup(lambda: self.monitor.os.environ.pop("ALERT_WEBHOOK_URL", None))
        self.monitor.notify(report.results, state)
        self.assertEqual(state["journal_cursor"], "s=old")
        self.assertEqual(state.get("alerts_seen"), {})

    def test_before_the_unit_has_logged_anything_the_next_run_still_starts_from_the_last_one(self):
        self.fake_journalctl("")  # no cursor line: an empty journal
        report = self.monitor.Report({"journal_since": 1_000})
        self.monitor.check_server_alerts(report)
        self.assertNotIn("journal_cursor", report.state)
        self.assertGreater(report.state["journal_since"], 1_000)  # the window moves, so the next run reads from here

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
        self.patched(server_json=lambda path, body=None: [{"round_id": r, "end_time": now - 3600} for r in views] if path == "/state/all" else views[path.rsplit("/", 1)[1]])

        def run(waited_hours):
            report = self.monitor.Report({"seal_since": {"1": now - waited_hours * 3600}})
            report.active["crisp-signal-server"] = True
            self.monitor.check_covers(report)
            return {name: level for level, name, _ in report.results}

        self.assertEqual(run(1), {"cover-1": "OK", "cover-2": "CRIT", "cover-3": "OK"})
        self.assertEqual(run(7)["cover-1"], "WARN")
        self.assertEqual(run(25)["cover-1"], "CRIT")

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
