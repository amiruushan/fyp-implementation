"""Synthetic checks of the verdict-trained attackers and the explanations."""

import itertools
import math
import unittest

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression

from compphish_impl import explanations as ex
from compphish_impl import trained_attacker as ta
from compphish_impl.attack_development import fit_binary_prior


def random_pages(rng, count, candidates=6):
    facts = rng.normal(size=(count, 3))
    available = rng.random((count, candidates)) < 0.9
    chance = 1 / (1 + np.exp(-(facts[:, [0]] * np.linspace(-2, 2, candidates) - 1)))
    return ta.Pages(facts, (facts[:, 1] > 0).astype(int), available,
                    available & (rng.random((count, candidates)) < chance),
                    tuple(f"g{i}" for i in range(count)))


class AttackerTests(unittest.TestCase):
    def setUp(self):
        self.rng = np.random.default_rng(5)
        self.pages, self.target = random_pages(self.rng, 200), random_pages(self.rng, 80)
        self.none = ta.no_explanation(200), ta.no_explanation(80)

    def test_table_without_explanation_is_the_step_7_rule(self):
        table = ta.VerdictTable(self.pages, self.none[0])
        profiles = [{"context": int(self.pages.context[i]),
                     "outcomes": {str(k): not self.pages.flips[i, k]
                                  for k in np.flatnonzero(self.pages.available[i])}} for i in range(200)]
        for context, failed in itertools.product((0, 1), ((), (2,), (1, 4), (0, 1, 2, 3))):
            left = tuple(str(k) for k in range(6) if k not in failed)
            expected = fit_binary_prior(profiles, context)(left, tuple((str(k), True) for k in failed))
            actual = table._score(context, (), failed)
            for name, value in expected.items():
                self.assertAlmostEqual(actual[int(name)], value)

    def test_logistic_matches_scikit_learn(self):
        X = np.hstack([np.ones((200, 1)), self.pages.facts])
        W = ta.fit_ridge_logistic(X, self.pages.flips, self.pages.available, 1.0)
        for k in range(6):
            rows = self.pages.available[:, k]
            # Scaling the constant column by 10 gives it the same 0.01 penalty.
            scaled = X[rows] * np.array([10, 1, 1, 1])
            model = LogisticRegression(C=1.0, fit_intercept=False, tol=1e-10, max_iter=5000).fit(
                scaled, self.pages.flips[rows, k])
            np.testing.assert_allclose(W[:, k], model.coef_[0] * [10, 1, 1, 1], atol=1e-4)

    def test_search_rules(self):
        tried = ta.run_attack(ta.FixedOrder(), self.target, self.none[1], 20)
        queries = ta.queries_to_flip(self.target, tried)
        for i, order in enumerate(tried):
            options = np.flatnonzero(self.target.available[i])
            flips = [k for k in options if self.target.flips[i, k]]
            self.assertEqual(order, list(options[options <= flips[0]] if flips else options))
            self.assertEqual(queries[i], len(order) + 1 if flips else 0)
        short = ta.queries_to_flip(self.target, ta.run_attack(ta.FixedOrder(), self.target, self.none[1], 3))
        np.testing.assert_array_equal(short, np.where(queries <= 3, queries, 0))

    def test_adaptive_policies_do_not_depend_on_the_later_budget(self):
        for learner in ta.LEARNERS:
            policy = learner(self.pages, self.none[0])
            long = ta.queries_to_flip(self.target, ta.run_attack(policy, self.target, self.none[1], 20))
            short = ta.queries_to_flip(self.target, ta.run_attack(policy, self.target, self.none[1], 4))
            np.testing.assert_array_equal(short, np.where(long <= 4, long, 0))

    def test_forced_choice_only_changes_the_first_round(self):
        first = np.zeros_like(self.target.flips)
        first[:, 5] = True
        tried = ta.run_attack(ta.FixedOrder(), self.target, self.none[1], 20, first)
        for i, order in enumerate(tried):
            self.assertEqual(order[0], 5 if self.target.available[i, 5]
                             else np.flatnonzero(self.target.available[i])[0])

    def test_attacker_uses_an_informative_explanation_and_survives_a_useless_one(self):
        def pages(count):
            answer = self.rng.integers(0, 12, size=count)
            flips = np.eye(12, dtype=bool)[answer]
            return ta.Pages(self.rng.normal(size=(count, 2)), np.zeros(count, int),
                            np.ones((count, 12), bool), flips, tuple(map(str, range(count)))), answer
        (learn, answer), (test, hidden) = pages(300), pages(200)
        useful = ex.as_explanation([(int(a),) for a in answer], 12), ex.as_explanation([(int(a),) for a in hidden], 12)
        noise = tuple(ex.as_explanation([(int(j),) for j in self.rng.integers(0, 12, n)], 12) for n in (300, 200))

        def success(pair):
            policy, _ = ta.fit_attacker(learn, pair[0], 5)
            return ta.flipped_by(ta.queries_to_flip(test, ta.run_attack(policy, test, pair[1], 5)), 5).mean()
        none = success((ta.no_explanation(300), ta.no_explanation(200)))
        self.assertGreater(success(useful), 0.95)
        self.assertLess(none, 0.55)
        self.assertLess(abs(success(noise) - none), 0.15)

    def test_draws_use_one_page_per_group_and_are_repeatable(self):
        groups = [f"g{i // 3}" for i in range(90)]
        draws = ta.learning_draws(groups, 25, 4, 7)
        self.assertEqual(draws, ta.learning_draws(groups, 25, 4, 7))
        self.assertTrue(all(len({groups[i] for i in draw}) == 25 for draw in draws))
        with self.assertRaises(ta.AttackerError):
            ta.learning_draws(groups, 31, 1, 7)

    def test_labels_follow_the_fixed_order(self):
        for estimate, interval, label in ((1, (0.2, 4), "no_material_effect"), (6, (1, 11), "positive"),
                                          (4, (1, 7), "unclear"), (-6, (-9, -1), "negative"),
                                          (0, (-6, 6), "unclear"), (5, (0.1, 10), "positive")):
            self.assertEqual(ta.label_result(estimate, interval, 5.0), label)


class ExplanationTests(unittest.TestCase):
    def setUp(self):
        rng = np.random.default_rng(9)
        self.X = np.round(rng.normal(size=(400, 5)), 1)
        self.y = (self.X[:, 0] + self.X[:, 1] * self.X[:, 2] + rng.normal(size=400) * 0.3 > 0).astype(int)

    def enumerate_shap(self, score, x, background):
        d, value = len(x), {}
        for size in range(d + 1):
            for subset in itertools.combinations(range(d), size):
                mixed = background.copy()
                mixed[:, list(subset)] = x[list(subset)]
                value[subset] = score(mixed).mean()
        result = np.zeros(d)
        for j in range(d):
            for subset in value:
                if j not in subset:
                    weight = math.factorial(len(subset)) * math.factorial(d - len(subset) - 1) / math.factorial(d)
                    result[j] += weight * (value[tuple(sorted((*subset, j)))] - value[subset])
        return result

    def test_boosting_shap_equals_full_enumeration(self):
        model = GradientBoostingClassifier(max_depth=3, n_estimators=30, random_state=1).fit(self.X, self.y)
        actual = ex.boosting_shap(model, self.X[:6], self.X[50:70])
        for i in range(6):
            np.testing.assert_allclose(actual[i], self.enumerate_shap(
                model.decision_function, self.X[i], self.X[50:70]), atol=1e-9)

    def test_linear_shap_equals_full_enumeration(self):
        weights = np.array([1.0, -2.0, 0.0, 0.5, 3.0])
        actual = ex.linear_shap(weights, self.X[:2], self.X[50:70])
        for i in range(2):
            np.testing.assert_allclose(actual[i], self.enumerate_shap(
                lambda Z: Z @ weights, self.X[i], self.X[50:70]), atol=1e-9)

    def test_lime_finds_the_only_feature_that_matters(self):
        weights = ex.lime_weights(lambda Z: (Z[:, 3] > 0).astype(float), self.X[:20], self.X,
                                  np.zeros(5, bool), 2000, 3)
        for row, x in zip(weights, self.X[:20]):
            if abs(x[3]) > 0.8:
                self.assertEqual(np.abs(row).argmax(), 3)
                self.assertEqual(row[3] > 0, x[3] > 0)

    def test_encoding(self):
        coded = ex.as_explanation([((2, -1), (0, 1)), ()], 3)
        np.testing.assert_allclose(coded.code, [[0.5, 0, -1], [0, 0, 0]])
        self.assertEqual(coded.keys[0], (((2, -1), (0, 1)), ((2, -1),)))
        cues = ex.ranked_cues(np.array([[0.1, 0.3, 0.3, -1]]), np.array([[True, True, True, True]]), 3, 1e-12)
        self.assertEqual(cues, [(1, 2, 0)])


if __name__ == "__main__":
    unittest.main()
