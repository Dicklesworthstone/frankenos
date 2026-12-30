#!/usr/bin/env python3
"""Tests of how `bench_guests.py` judges its samples, with planted faults (`fos-ooriy.1`). No guest runs here."""
import copy
import random
import sys
import tomllib
import unittest
import unittest.mock
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import bench_guests as bench  # noqa: E402

DONE = f"bench done cells={len(bench.CELLS)} failed=0"


def comparison(ratio=3.0, blocks=6, control=1.0, noise=0.02, drift=0.0, seed=7):
    """What a run would leave behind if each call took `ratio` times as long on FrankenOS, on a host that gets
    slower by `drift` from one boot to the next."""
    chance = random.Random(seed)
    plan = dict(blocks=blocks, order=list(bench.ORDER), cells=dict(bench.CELLS), max_log_sd=bench.MAX_LOG_SD,
                control_band=list(bench.CONTROL_BAND), samples=bench.SAMPLES, host="test", qemu="QEMU", accel="hvf",
                smp=1, prepared=dict(arch="aarch64", program_sha256="ab", efi_sha256="ef", commit="c" * 40,
                                     linux=dict(release="6.12", package="linux.apk")))
    boots = []
    for number, system in enumerate(bench.ORDER * blocks):
        samples = []
        for cell in bench.CELLS:
            slower = (control if cell == bench.CONTROL else ratio) if system == "fos" else 1.0
            for _ in range(5):
                took = 100_000 * slower * (1 + drift) ** number * chance.lognormvariate(0, noise)
                samples.append([cell, 100, round(took)])
        boots.append(dict(boot=number, system=system, stop=0, load=1.0, seconds=9.0, said=[DONE], samples=samples))
    return plan, boots


class Judged(unittest.TestCase):
    def status(self, plan, boots):
        return bench.judge(plan, boots)["status"]

    def test_a_known_ratio_is_found_and_a_loss_is_a_result(self):
        for ratio, verdict in ((3.0, "LOSS"), (0.4, "WIN")):
            result = bench.judge(*comparison(ratio))
            self.assertEqual((result["status"], result["embedding"]), ("measured", "Native"))
            got = result["cells"]["getppid"]
            self.assertLess(got["low"], ratio * 1.01)
            self.assertGreater(got["high"], ratio * 0.99)
            self.assertAlmostEqual(got["ratio"] / ratio, 1, delta=0.03)
            self.assertEqual((got["verdict"], got["blocks"], len(got["samples"])), (verdict, 6, 60))

    def test_the_order_of_the_boots_cancels_a_host_that_slows_down(self):
        result = bench.judge(*comparison(1.0, noise=0.001, drift=0.02))
        self.assertAlmostEqual(result["cells"]["stat"]["ratio"], 1, delta=0.002)

    def test_a_boot_counts_with_its_median_and_not_with_its_best_sample(self):
        plan, boots = comparison(2.0, noise=0.0)
        for row in boots:
            fast = {"linux": 1, "fos": 2}[row["system"]]
            row["samples"] = [[cell, count, round(took * (0.5 if at % 5 < fast else 1.5 if at % 5 == 4 else 1))]
                              for at, (cell, count, took) in enumerate(row["samples"])]
        got = bench.judge(plan, boots)["cells"]["stat"]
        self.assertEqual((got["linux_ns"], got["fos_ns"], got["ratio"]), (1000, 2000, 2))

    def test_nothing_counts_when_the_control_differs(self):
        for control in (1.2, 0.8):
            result = bench.judge(*comparison(control=control))
            self.assertEqual(result["status"], "did_not_run")
            self.assertIn("compute", result["missing"][0])
        # Empty cell list, omitted compute control, non-ABBA order, and zero samples never measure green.
        empty_plan, empty_boots = comparison()
        empty_plan["cells"] = {}
        for row in empty_boots:
            row["said"] = ["bench done cells=0 failed=0"]
            row["samples"] = []
        self.assertEqual(bench.judge(empty_plan, empty_boots)["status"], "did_not_run")

        no_ctrl_plan, no_ctrl_boots = comparison()
        no_ctrl_plan["cells"].pop(bench.CONTROL)
        done_no_ctrl = f"bench done cells={len(no_ctrl_plan['cells'])} failed=0"
        for row in no_ctrl_boots:
            row["said"] = [done_no_ctrl]
            row["samples"] = [s for s in row["samples"] if s[0] != bench.CONTROL]
        self.assertEqual(bench.judge(no_ctrl_plan, no_ctrl_boots)["status"], "did_not_run")

        bad_order_plan, bad_order_boots = comparison()
        bad_order_plan["order"] = ["linux", "linux", "fos", "fos"]
        for i, row in enumerate(bad_order_boots):
            row["system"] = bad_order_plan["order"][i % 4]
        self.assertEqual(bench.judge(bad_order_plan, bad_order_boots)["status"], "did_not_run")

        zero_samples_plan, zero_samples_boots = comparison()
        zero_samples_plan["samples"] = 0
        for row in zero_samples_boots:
            row["samples"] = []
        self.assertEqual(bench.judge(zero_samples_plan, zero_samples_boots)["status"], "did_not_run")

        # Non-finite, inverted, boolean, or non-positive control_band / max_log_sd / blocks fail closed.
        for bad_band in ([0.0, float("inf")], [1.05, 0.95], [True, 2.0], [0.95], [-1.0, 2.0]):
            bp, bb = comparison()
            bp["control_band"] = bad_band
            self.assertEqual(bench.judge(bp, bb)["status"], "did_not_run", bad_band)
        for bad_sd in (float("nan"), float("inf"), 0, -0.1, True):
            sp, sb = comparison()
            sp["max_log_sd"] = bad_sd
            self.assertEqual(bench.judge(sp, sb)["status"], "did_not_run", bad_sd)
        for bad_blocks in (0, -1, True):
            kp, kb = comparison()
            kp["blocks"] = bad_blocks
            self.assertEqual(bench.judge(kp, kb)["status"], "did_not_run", bad_blocks)

    def test_a_wrong_answer_fails_whatever_else_holds(self):
        plan, boots = comparison()
        boots[5]["said"] = ["bench failed: stat: 3 of 4 are right", DONE.replace("failed=0", "failed=1")]
        self.assertEqual(self.status(plan, boots), "failed")
        # Nonzero failed= summary without a preceding bench failed line is still a failure.
        plan2, boots2 = comparison()
        boots2[5]["said"] = [DONE.replace("failed=0", "failed=1")]
        self.assertEqual(self.status(plan2, boots2), "failed")
        # A declared --plant fault that went undetected must fail, never measure green.
        planted_plan, planted_boots = comparison()
        planted_plan["prepared"]["planted"] = "stat"
        res = bench.judge(planted_plan, planted_boots)
        self.assertEqual(res["status"], "failed")
        self.assertTrue(any("planted fault" in msg for msg in res["wrong"]))

    def test_a_boot_that_is_missing_late_or_swapped_gives_no_result(self):
        plan, good = comparison()
        late, silent, short, thin, twice, swapped = (copy.deepcopy(good) for _ in range(6))
        late[3]["stop"] = "deadline"
        silent[8]["said"] = []
        # The last line of the program does not say how many samples have arrived.
        short[8]["samples"] = [row for row in short[8]["samples"] if row[0] != "stat"]
        del thin[8]["samples"][-1]
        twice[8]["samples"].append(twice[8]["samples"][-1])
        swapped[0]["system"], swapped[1]["system"] = "fos", "linux"
        for boots in (late, silent, short, thin, twice, swapped, good[:-1], good[:-4], good + good[-4:], []):
            self.assertEqual(self.status(plan, boots), "did_not_run")
        for boots, said in ((short, "0 samples of stat"), (thin, "4 samples of spawn_wait")):
            self.assertEqual(bench.judge(plan, boots)["missing"][0], f"boot 8 linux: {said}, not 5")
        # Boolean stop=False is not integer exit code 0, and undeclared foreign cells cannot pass silently.
        bool_stop = copy.deepcopy(good)
        bool_stop[2]["stop"] = False
        self.assertEqual(self.status(plan, bool_stop), "did_not_run")
        foreign = copy.deepcopy(good)
        foreign[2]["samples"].append(["rogue_cell", 100, 100_000])
        res_foreign = bench.judge(plan, foreign)
        self.assertEqual(res_foreign["status"], "did_not_run")
        self.assertTrue(any("unexpected cell rogue_cell" in msg for msg in res_foreign["missing"]))

    def test_a_block_counts_only_with_the_boots_that_were_declared(self):
        plan, good = comparison()
        for systems in (["linux"] * 4, ["fos"] * 4, ["linux", "linux", "fos", "fos"], ["linux", "fos", "fos", "fos"]):
            boots = copy.deepcopy(good)
            for row, system in zip(boots[4:8], systems):
                row["system"] = system
            result = bench.judge(plan, boots)
            self.assertEqual(result["status"], "did_not_run")
            self.assertEqual(result["missing"][0], "the boots are not those declared")
            self.assertIn("stat: 5 complete blocks, not 6", result["missing"])
            self.assertEqual(result["cells"]["stat"]["blocks"], 5)

    def test_a_sample_without_calls_or_time_is_missing(self):
        plan, good = comparison()
        # Three samples of five take the median of a boot with them, and one does not.
        for damaged, field, value in ((3, 2, 0), (1, 2, 0), (1, 1, 0), (5, 2, 0), (1, 2, 10**400), (5, 2, 10**300)):
            boots = copy.deepcopy(good)
            for sample in [row for row in boots[8]["samples"] if row[0] == "stat"][:damaged]:
                sample[field] = value
            result = bench.judge(plan, boots)
            self.assertEqual(result["status"], "did_not_run")
            self.assertEqual(result["missing"][0], f"boot 8 linux: {5 - damaged} samples of stat, not 5")
            self.assertEqual("stat: 5 complete blocks, not 6" in result["missing"], damaged == 5)
        # Booleans (0 < True < TOO_MUCH) and truncated 1-element samples must not pass or crash.
        for bad_sample in (["stat", True, 100_000], ["stat", 100, True], ["stat"]):
            boots = copy.deepcopy(good)
            for i, row in enumerate(boots[8]["samples"]):
                if row[0] == "stat":
                    boots[8]["samples"][i] = bad_sample
                    break
            result = bench.judge(plan, boots)
            self.assertEqual(result["status"], "did_not_run")
            self.assertEqual(result["missing"][0], "boot 8 linux: 4 samples of stat, not 5")

    def test_a_ratio_without_an_interval_is_no_result(self):
        plan, boots = comparison()
        series = bench.lab08.evaluate_paired_series
        for gone in ("geom_mean_ratio", "ci_95_low", "ci_95_high"):
            def overflow(spec, gone=gone):
                return series(spec) | {gone: None, "verdict": "NUMERIC_OVERFLOW"}

            with unittest.mock.patch.object(bench.lab08, "evaluate_paired_series", overflow):
                result = bench.judge(plan, boots)
            self.assertEqual((result["status"], result["cells"]), ("did_not_run", {}))
            self.assertIn("stat: NUMERIC_OVERFLOW ", result["missing"])

    def test_an_imitated_processor_gives_ratios_and_no_result(self):
        plan, boots = comparison()
        plan["accel"] = "tcg"
        result = bench.judge(plan, boots)
        self.assertEqual((result["status"], result["missing"]), ("did_not_run", ["the processor was imitated"]))
        self.assertAlmostEqual(result["cells"]["stat"]["ratio"], 3, delta=0.1)
        # Unknown or non-hardware accelerators cannot pass as measured, and strict JSON rejects NaN/duplicates.
        for bad_accel in ("", "fake", "tcg-icount", None):
            ap, ab = comparison()
            ap["accel"] = bad_accel
            self.assertEqual(bench.judge(ap, ab)["status"], "did_not_run", bad_accel)
        for bad_json in ('{"a": NaN}', '{"a": Infinity}', '{"a": 1, "a": 2}'):
            with self.assertRaises(ValueError):
                bench._strict_json(bad_json)

    def test_fewer_blocks_than_a_result_needs_only_describe(self):
        result = bench.judge(*comparison(blocks=5))
        self.assertEqual(result["status"], "did_not_run")
        self.assertEqual(result["cells"]["stat"]["verdict"], "DESCRIPTIVE_ONLY")

    def test_one_side_that_swings_fails_although_the_ratio_stands(self):
        plan, boots = comparison(noise=0.001)
        for row in boots:
            swing = 3 if row["boot"] // 4 % 2 else 1
            row["samples"] = [[cell, count, took * (swing if cell == "stat" else 1)]
                              for cell, count, took in row["samples"]]
        result = bench.judge(plan, boots)
        self.assertEqual((result["status"], result["unstable"]), ("failed", ["stat"]))
        self.assertAlmostEqual(result["cells"]["stat"]["ratio"], 3, delta=0.02)

    def test_the_rows_say_what_was_measured(self):
        plan, boots = comparison()
        for row in boots:
            if row["system"] == "fos":
                row["samples"] = [[cell, count, took * 1000] for cell, count, took in row["samples"]]
        boots[1]["samples"] = [[cell, count, took * (4 if at % 5 == 4 else 1)]
                               for at, (cell, count, took) in enumerate(boots[1]["samples"])]
        plan["control_band"] = [0.1, 1e6]
        result = bench.judge(plan, boots)
        rows = tomllib.loads(bench.ledger(plan, result, "d" * 64))["entries"]
        self.assertEqual(len(rows), len(bench.CELLS) - 1)
        for row in rows:
            self.assertTrue(row["linux_ratio_claimed"])
            self.assertAlmostEqual(row["ratio_milli"] / 1000, row["candidate_ps"] / row["incumbent_ps"], delta=5)
            self.assertLess(row["ratio_low_milli"], row["ratio_milli"])
            self.assertLess(row["ratio_milli"], row["ratio_high_milli"])
            self.assertAlmostEqual(row["p50_us"], 3000, delta=150)
            self.assertGreater(row["p99_us"], 3 * row["p50_us"])
            self.assertEqual(row["commit"], "c" * 40)
            self.assertEqual("Nobody has counted them" in row["notes"], row["durability_class"] == "Sync")
        self.assertEqual({row["durability_class"] for row in rows if "write_sync" in row["id"]}, {"Sync"})


if __name__ == "__main__":
    unittest.main()
