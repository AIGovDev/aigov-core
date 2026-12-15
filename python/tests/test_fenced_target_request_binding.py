from aigov_py.fenced_target import _request_digest


def test_request_digest_is_stable_for_equivalent_json_values():
    one = _request_digest("r", "a", 7, "k", "v", {"b": 2, "a": 1})
    two = _request_digest("r", "a", 7, "k", "v", {"a": 1, "b": 2})
    assert one == two


def test_request_digest_changes_for_each_mutation_or_fencing_binding():
    original = ("r", "a", 7, "k", "v", {"args": [1]})
    digest = _request_digest(*original)
    for index, replacement in ((0, "r2"), (1, "a2"), (2, 8), (3, "k2"), (4, "v2"), (5, {"args": [2]})):
        changed = list(original)
        changed[index] = replacement
        assert _request_digest(*changed) != digest
