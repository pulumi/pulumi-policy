# Copyright 2016-2020, Pulumi Corporation.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import unittest

from typing import Callable, List

import pulumi_policy.proxy as proxy

class ProxyTests(unittest.TestCase):
    def assert_raises_unknown_value(self,
                                       c: Callable,
                                       expected_unknown_type_sentinel: str,
                                       expected_props: List[str]):
        with self.assertRaises(proxy.UnknownValueError) as cm:
            c()

        self.assertEqual(expected_props, cm.exception.props)
        self.assertEqual(expected_unknown_type_sentinel, cm.exception.unknown_type_sentinel)


    def test_returns_values_at_properties_that_are_not_unknown(self):
        self.assertEqual(proxy.unknown_checking_proxy({"foo": "bar"})["foo"], "bar")
        self.assertEqual(proxy.unknown_checking_proxy({"foo": 0})["foo"], 0)
        self.assertEqual(proxy.unknown_checking_proxy({"foo": True})["foo"], True)
        self.assertEqual(proxy.unknown_checking_proxy({"foo": False})["foo"], False)
        self.assertEqual(proxy.unknown_checking_proxy({"foo": {"bar": "baz"}})["foo"]["bar"], "baz")
        self.assertEqual(proxy.unknown_checking_proxy({"foo": ["bar"]})["foo"][0], "bar")
        self.assertEqual(proxy.unknown_checking_proxy({"foo": [0]})["foo"][0], 0)
        self.assertEqual(proxy.unknown_checking_proxy({"foo": [True]})["foo"][0], True)
        self.assertEqual(proxy.unknown_checking_proxy({"foo": [False]})["foo"][0], False)


    def test_raises_on_unknown_value(self):
        self.assert_raises_unknown_value(
            lambda: proxy.unknown_checking_proxy({"foo": proxy.UNKNOWN_BOOLEAN_VALUE})["foo"],
            proxy.UNKNOWN_BOOLEAN_VALUE,
            ["foo"])

        self.assert_raises_unknown_value(
            lambda: proxy.unknown_checking_proxy({"foo": proxy.UNKNOWN_NUMBER_VALUE})["foo"],
            proxy.UNKNOWN_NUMBER_VALUE,
            ["foo"])

        self.assert_raises_unknown_value(
            lambda: proxy.unknown_checking_proxy({"foo": proxy.UNKNOWN_STRING_VALUE})["foo"],
            proxy.UNKNOWN_STRING_VALUE,
            ["foo"])

        self.assert_raises_unknown_value(
            lambda: proxy.unknown_checking_proxy({"foo": proxy.UNKNOWN_ARRAY_VALUE})["foo"],
            proxy.UNKNOWN_ARRAY_VALUE,
            ["foo"])

        self.assert_raises_unknown_value(
            lambda: proxy.unknown_checking_proxy({"foo": proxy.UNKNOWN_ASSET_VALUE})["foo"],
            proxy.UNKNOWN_ASSET_VALUE,
            ["foo"])

        self.assert_raises_unknown_value(
            lambda: proxy.unknown_checking_proxy({"foo": proxy.UNKNOWN_ARCHIVE_VALUE})["foo"],
            proxy.UNKNOWN_ARCHIVE_VALUE,
            ["foo"])

        self.assert_raises_unknown_value(
            lambda: proxy.unknown_checking_proxy({"foo": proxy.UNKNOWN_OBJECT_VALUE})["foo"],
            proxy.UNKNOWN_OBJECT_VALUE,
            ["foo"])


    def test_raises_on_nested_unknown_value(self):
        self.assert_raises_unknown_value(
            lambda: proxy.unknown_checking_proxy({"foo": {"bar": proxy.UNKNOWN_BOOLEAN_VALUE}})["foo"]["bar"],
            proxy.UNKNOWN_BOOLEAN_VALUE,
            ["foo", "bar"])

        self.assert_raises_unknown_value(
            lambda: proxy.unknown_checking_proxy({"foo": [proxy.UNKNOWN_BOOLEAN_VALUE]})["foo"][0],
            proxy.UNKNOWN_BOOLEAN_VALUE,
            ["foo", "0"])

        def list_loop():
            props = proxy.unknown_checking_proxy({"foo": [True, proxy.UNKNOWN_BOOLEAN_VALUE, False]})
            count = 0
            for _ in props["foo"]:
                count += 1

        self.assert_raises_unknown_value(list_loop, proxy.UNKNOWN_BOOLEAN_VALUE, ["foo", "1"])

        def list_enum():
            props = proxy.unknown_checking_proxy({"foo": [True, proxy.UNKNOWN_BOOLEAN_VALUE, False]})
            count = 0
            for _, __ in enumerate(props["foo"]):
                count += 1

        self.assert_raises_unknown_value(list_enum, proxy.UNKNOWN_BOOLEAN_VALUE, ["foo", "1"])

        def dict_items():
            props = proxy.unknown_checking_proxy({"foo": {"a": True, "b": proxy.UNKNOWN_BOOLEAN_VALUE, "c": False}})
            count = 0
            for _ in props["foo"].items():
                count += 1

        self.assert_raises_unknown_value(dict_items, proxy.UNKNOWN_BOOLEAN_VALUE, ["foo", "b"])

        def dict_values():
            props = proxy.unknown_checking_proxy({"foo": {"a": True, "b": proxy.UNKNOWN_BOOLEAN_VALUE, "c": False}})
            count = 0
            for _ in props["foo"].values():
                count += 1

        self.assert_raises_unknown_value(dict_values, proxy.UNKNOWN_BOOLEAN_VALUE, ["foo", "b"])


    def test_list_equality(self):
        props = proxy.unknown_checking_proxy({"foo": ["a", "b"], "bar": ["a", "b"]})
        self.assertTrue(props["foo"] == ["a", "b"])
        self.assertTrue(["a", "b"] == props["foo"])
        self.assertFalse(props["foo"] != ["a", "b"])
        self.assertFalse(["a", "b"] != props["foo"])
        self.assertTrue(props["foo"] == props["bar"])
        self.assertFalse(props["foo"] != props["bar"])

        self.assertTrue(proxy.unknown_checking_proxy({"foo": []})["foo"] == [])

        for other in [["a"], ["a", "b", "c"], ["b", "a"], ["a", "c"], [], ("a", "b"), "ab", None,
                      {"a": 1, "b": 2}]:
            self.assertFalse(props["foo"] == other, other)
            self.assertFalse(other == props["foo"], other)
            self.assertTrue(props["foo"] != other, other)
            self.assertTrue(other != props["foo"], other)


    def test_nested_list_equality(self):
        expected = {"foo": {"cidrBlocks": ["0.0.0.0/0"], "nested": [["a"], {"b": ["c"]}]}}
        other = {"foo": {"cidrBlocks": ["10.0.0.0/8"], "nested": [["a"], {"b": ["c"]}]}}
        props = proxy.unknown_checking_proxy(expected)
        self.assertTrue(props == expected)
        self.assertTrue(expected == props)
        self.assertFalse(props != expected)
        self.assertTrue(props["foo"]["cidrBlocks"] == ["0.0.0.0/0"])
        self.assertTrue(props["foo"]["nested"] == [["a"], {"b": ["c"]}])
        self.assertTrue([["a"], {"b": ["c"]}] == props["foo"]["nested"])
        self.assertFalse(props["foo"]["nested"] == [["a"], {"b": ["d"]}])
        self.assertTrue(props["foo"]["nested"] != [["x"], {"b": ["c"]}])
        self.assertFalse(props == other)
        self.assertTrue(props != other)


    def test_list_equality_raises_on_unknown_value(self):
        def compare(other):
            props = proxy.unknown_checking_proxy({"foo": ["a", proxy.UNKNOWN_STRING_VALUE]})
            return props["foo"] == other

        def compare_reflected(other):
            props = proxy.unknown_checking_proxy({"foo": ["a", proxy.UNKNOWN_STRING_VALUE]})
            return other == props["foo"]

        def compare_ne(other):
            props = proxy.unknown_checking_proxy({"foo": ["a", proxy.UNKNOWN_STRING_VALUE]})
            return props["foo"] != other

        for c in [compare, compare_reflected, compare_ne]:
            self.assert_raises_unknown_value(lambda: c(["a", "b"]), proxy.UNKNOWN_STRING_VALUE, ["foo", "1"])
            self.assert_raises_unknown_value(lambda: c(["x", "b"]), proxy.UNKNOWN_STRING_VALUE, ["foo", "1"])
            self.assert_raises_unknown_value(
                lambda: c(proxy.unknown_checking_proxy({"bar": ["a", "b"]})["bar"]),
                proxy.UNKNOWN_STRING_VALUE,
                ["foo", "1"])

        self.assert_raises_unknown_value(
            lambda: proxy.unknown_checking_proxy({"foo": {"bar": [[proxy.UNKNOWN_NUMBER_VALUE]]}})
            == {"foo": {"bar": [[1]]}},
            proxy.UNKNOWN_NUMBER_VALUE,
            ["foo", "bar", "0", "0"])

        # A list of another length is not equal, whatever its unknown items are.
        props = proxy.unknown_checking_proxy({"foo": ["a", proxy.UNKNOWN_STRING_VALUE]})
        self.assertFalse(props["foo"] == ["a"])
        self.assertTrue(props["foo"] != ["a", "b", "c"])


    def test_list_slicing(self):
        props = proxy.unknown_checking_proxy({"foo": ["a", "b", proxy.UNKNOWN_STRING_VALUE, "d"]})
        self.assertTrue(props["foo"][0:2] == ["a", "b"])
        self.assertTrue(["a", "b"] == props["foo"][:2])
        self.assertTrue(props["foo"][3:] == ["d"])
        self.assertTrue(props["foo"][::3] == ["a", "d"])
        self.assertEqual(props["foo"][1:2][0], "b")
        self.assertEqual(len(props["foo"][1:]), 3)

        self.assert_raises_unknown_value(lambda: props["foo"][2:3][0], proxy.UNKNOWN_STRING_VALUE, ["foo", "2"])
        self.assert_raises_unknown_value(lambda: props["foo"][1:][1], proxy.UNKNOWN_STRING_VALUE, ["foo", "2"])
        self.assert_raises_unknown_value(lambda: props["foo"][1:][-2], proxy.UNKNOWN_STRING_VALUE, ["foo", "2"])
        self.assert_raises_unknown_value(lambda: props["foo"][::-1][1], proxy.UNKNOWN_STRING_VALUE, ["foo", "2"])
        self.assert_raises_unknown_value(lambda: props["foo"][1:][1:][0], proxy.UNKNOWN_STRING_VALUE, ["foo", "2"])
        self.assert_raises_unknown_value(lambda: list(props["foo"][1:]), proxy.UNKNOWN_STRING_VALUE, ["foo", "2"])
        self.assert_raises_unknown_value(
            lambda: props["foo"][2:] == ["c", "d"], proxy.UNKNOWN_STRING_VALUE, ["foo", "2"])

        nested = proxy.unknown_checking_proxy({"foo": [{"bar": proxy.UNKNOWN_NUMBER_VALUE}]})
        self.assert_raises_unknown_value(
            lambda: nested["foo"][0:1][0]["bar"], proxy.UNKNOWN_NUMBER_VALUE, ["foo", "0", "bar"])
