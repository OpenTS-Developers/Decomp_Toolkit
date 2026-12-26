"""Tree matching primitives adapted from HoMM3 helper_search (CC0-1.0).

https://github.com/sushi-shi/homm3-decomp/tree/176327068afb99e28518c7359ac73e1c2a0c226d/scripts/homm3/analysis
"""
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import helper_tree as H


def T(*parts):
    return tuple(parts)


THIS = H.THIS_OBJ


def member(name, obj=THIS):
    return (".", name, obj)


def fn(name, body, **extra):
    fields = dict(display=name, mangled="", file="src/x.cpp", line=1, end=2,
                  kind="CXX_METHOD", method=True, static=False, in_class=False,
                  params=[], result="int")
    fields.update(extra)
    return H.Function(name=name, body=body, **fields)


class UnifyTests(unittest.TestCase):
    def test_metavariable_binds_consistently(self):
        pattern = ("+", "", (H.META, "P0"), (H.META, "P0"))
        self.assertIsNotNone(H.unify(pattern, ("+", "", ("l", "a"), ("l", "a")), {}))
        self.assertIsNone(H.unify(pattern, ("+", "", ("l", "a"), ("l", "b")), {}))

    def test_commutative_operands_match_in_either_order(self):
        pattern = ("==", "", member("A::m"), ("i", "3"))
        target = ("==", "", ("i", "3"), member("A::m"))
        self.assertIsNotNone(H.unify(H.to_pattern(pattern), target, {}))

    def test_non_commutative_order_is_kept(self):
        pattern = ("-", "", (H.META, "P0"), ("i", "1"))
        self.assertIsNone(H.unify(pattern, ("-", "", ("i", "1"), ("l", "x")), {}))

    def test_this_object_binds_a_pointer_dereference(self):
        helper = H.to_pattern(member("A::m"))
        target = member("A::m", ("*", "", ("l", "p")))
        env = H.unify(helper, target, {})
        self.assertEqual(env["S"], ("*", "", ("l", "p")))

    def test_bare_this_matches_the_pointer_itself(self):
        helper = H.to_pattern(("call", "f", ("this", "")))
        env = H.unify(helper, ("call", "f", ("l", "p")), {})
        self.assertEqual(env["S"], ("*", "", ("l", "p")))

    def test_helper_local_binds_only_a_variable(self):
        pattern = (H.META, "Lit")
        self.assertIsNotNone(H.unify(pattern, ("l", "x"), {}))
        self.assertIsNone(H.unify(pattern, ("i", "0"), {}))


class PatternTests(unittest.TestCase):
    def test_return_expression_helper(self):
        body = ("{}", "", ("return", "", ("[]", "", member("A::cells"), ("p", "0"))))
        [pattern] = H.helper_patterns(fn("A::cell", body))
        self.assertEqual(pattern.form, "expr")
        self.assertEqual(pattern.trees[0], ("[]", "", ("." , "A::cells", H.SELF), (H.META, "P0")))
        self.assertEqual(pattern.size, 2)

    def test_if_return_pair_becomes_ternary_and_condition(self):
        body = ("{}", "",
                ("if", "", ("==", "", ("p", "0"), ("i", "-1")),
                 ("return", "", ("i", "0"))),
                ("return", "", ("[]", "", member("A::v"), ("p", "0"))))
        forms = [p.form for p in H.helper_patterns(fn("A::get", body))]
        self.assertEqual(forms, ["ternary", "cond"])

    def test_bool_if_return_pair_is_its_condition(self):
        body = ("{}", "", ("if", "", ("<", "", ("p", "0"), ("i", "3")),
                           ("return", "", ("b", "true")), ("return", "", ("b", "false"))))
        [pattern] = H.helper_patterns(fn("ok", body))
        self.assertEqual(pattern.form, "expr")

    def test_void_statement_list(self):
        body = ("{}", "", ("=", "", member("P::x"), ("p", "0")),
                ("=", "", member("P::y"), ("p", "1")))
        [pattern] = H.helper_patterns(fn("P::set", body))
        self.assertEqual(pattern.form, "stmts")
        self.assertEqual(len(pattern.trees), 2)


class SearchTests(unittest.TestCase):
    def setUp(self):
        self.helper = fn("P::set", ("{}", "", ("=", "", member("P::x"), ("p", "0")),
                                    ("=", "", member("P::y"), ("p", "1"))))
        obj = ("*", "", ("l", "pt"))
        self.caller = fn("caller", ("{}", "",
                                    ("decl", "pt", ("call", "make")),
                                    ("=", "", member("P::x", obj), ("i", "4")),
                                    ("=", "", member("P::y", obj), ("i", "5")),
                                    ("call", "use", ("l", "pt"))))
        self.other = fn("other", ("{}", "", ("=", "", member("P::x", obj), ("i", "4"))))

    def test_statement_run_is_found_with_bindings(self):
        families = H.find_helper_matches([self.helper, self.caller, self.other])
        [family] = [f for f in families if f["helpers"][0] is self.helper]
        [site] = family["sites"]
        self.assertIs(site["caller"], self.caller)
        self.assertEqual(site["bindings"]["P0"], "4")

    def test_identical_helpers_form_one_family_without_self_matches(self):
        twin = fn("Q::set", self.helper.body, file="src/y.cpp")
        [family] = H.find_helper_matches([self.helper, twin, self.caller])
        self.assertEqual({h.name for h in family["helpers"]}, {"P::set", "Q::set"})
        self.assertEqual([s["caller"].name for s in family["sites"]], ["caller"])

    def test_count_calls(self):
        self.assertEqual(H.count_calls(self.caller, fn("use", ("{}", ""))), 1)


class ClusterTests(unittest.TestCase):
    def test_canonical_renames_variables_by_first_use(self):
        a = ("+", "", ("l", "x"), ("p", "0"))
        b = ("+", "", ("l", "y"), ("p", "2"))
        self.assertEqual(H.canonical(a), H.canonical(b))

    def test_repeated_statement_in_three_functions_clusters(self):
        stmt = ("call", "g", ("call", "h", (".", "A::a", ("*", "", ("l", "q")))),
                ("call", "k", ("i", "1"), ("i", "2")))
        functions = [fn(f"f{i}", ("{}", "", stmt), file=f"src/f{i}.cpp") for i in range(3)]
        clusters = H.find_clusters(functions, min_size=4, min_functions=3)
        self.assertTrue(clusters)
        self.assertEqual(clusters[0]["functions"], 3)
