#!/usr/bin/env python3
# Copyright (c) 2026
# 厦门市美亚柏科信息安全研究所有限公司
# Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
# SPDX-License-Identifier: LicenseRef-MassDB-Commercial
# Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
# Upstream and third-party components retain their respective licenses.

import importlib.util
from pathlib import Path
import sys
import unittest


def load_checker():
    path = Path(__file__).resolve().parent / "verify_formal_invariants.py"
    spec = importlib.util.spec_from_file_location("verify_formal_invariants", path)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class FormalInvariantsModelCheckerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.checker = load_checker()

    def test_all_six_fixed_models_pass_exhaustively(self):
        results = self.checker.run_all_fixed_models()
        self.assertEqual(len(results), 6)
        for result in results:
            with self.subTest(model=result.name):
                self.assertTrue(
                    result.passed,
                    f"{result.name} failed {result.violated_invariant}: {result.counterexample}",
                )
                self.assertGreater(result.states_explored, 1)
                self.assertGreater(result.transitions_explored, 1)

    def test_every_historical_bug_mutation_produces_shortest_counterexample(self):
        mutations = self.checker.run_all_counterexample_mutations()
        self.assertEqual(len(mutations), 10)
        for result in mutations:
            with self.subTest(mutation=result.name):
                self.assertFalse(result.passed, f"Mutation {result.name} unexpectedly passed")
                self.assertIsNotNone(result.violated_invariant)
                self.assertGreaterEqual(len(result.counterexample), 2)

    def test_cli_exit_code_zero_with_counterexamples(self):
        self.assertEqual(0, self.checker.main(["--check-counterexamples"]))


if __name__ == "__main__":
    unittest.main()
