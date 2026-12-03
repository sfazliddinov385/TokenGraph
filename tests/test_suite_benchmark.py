from tokengraph.suite_benchmark import benchmark_all, score_rule


def test_default_mixed_benchmark_meets_all_release_thresholds():
    s = benchmark_all(42)
    assert s["passed"] and s["benign_records"] >= 50000
    assert set(k[0] for k in s["rules"]) == set("ABCD")
    assert s["correct"] == s["expected"] == 18
    assert s["false_alerts"] == 1
    assert all(not row["missed_evidence"] for row in s["rules"].values())


def test_wrong_evidence_is_both_a_miss_and_an_extra():
    result = score_rule({("first","expected")},{("first","unrelated")})
    assert result == {"expected":1,"correct":0,"missed_evidence":[("first","expected")],
                      "false_evidence":[("first","unrelated")]}
