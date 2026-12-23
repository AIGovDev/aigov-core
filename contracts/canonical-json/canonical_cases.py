"""Adversarial inputs for canonical JSON. This file is identical in AIGov Core and Compliance Engine
(its SHA-256 is pinned in both repositories). Each factory returns the Python object to serialize."""


def _nan():
    return float("nan")


def _inf():
    return float("inf")


def _mixed_keys():
    return {1: "a", "b": 2}


def _lone_surrogate():
    return {"x": "\ud800"}


def _int_key():
    return {1: "a", 2: "b"}


CASES = [
    ("sorted_keys", lambda: {"b": 1, "a": 2}),
    ("nested_sorted", lambda: {"z": {"y": [3, {"b": 1, "a": 0}]}, "a": None}),
    ("unicode_keys_codepoint_order", lambda: {"é": 1, "e": 2, "éx": 3}),
    ("emoji_surrogate_pair", lambda: {"s": "😀"}),
    ("control_characters", lambda: {"s": "\u0000\u001f\"\\/"}),
    ("float_integral", lambda: {"x": 1.0}),
    ("float_point_one", lambda: {"x": 0.1}),
    ("float_1e16", lambda: {"x": 1e16}),
    ("float_1e_minus_7", lambda: {"x": 1e-7}),
    ("float_negative_zero", lambda: {"x": -0.0}),
    ("float_huge", lambda: {"x": 1.5e300}),
    ("int_2_pow_64", lambda: {"x": 2**64}),
    ("int_min_64", lambda: {"x": -(2**63)}),
    ("bool_vs_int", lambda: {"t": True, "f": False, "one": 1, "zero": 0}),
    ("nan_value", lambda: {"x": _nan()}),
    ("infinity_value", lambda: {"x": _inf()}),
    ("negative_infinity_value", lambda: {"x": -_inf()}),
    ("integer_keys_coerced", _int_key),
    ("mixed_key_types", _mixed_keys),
    ("lone_surrogate", _lone_surrogate),
    ("tuple_as_array", lambda: {"x": (1, 2)}),
    ("empty_object_and_array", lambda: {"o": {}, "a": []}),
    ("null_top_level", lambda: None),
    ("string_top_level", lambda: "é"),
]
