import json
import subprocess
import sys

from tokengraph.benchmark import score_findings


def test_benchmark_from_cli():
    run = subprocess.run(
        [sys.executable, "-m", "tokengraph", "benchmark", "--json"],
        check=True, capture_output=True, text=True,
    )
    score = json.loads(run.stdout)
    assert score["total_events"] == 50973
    assert score["benign_events"] == 50943
    assert score["confirmed_findings"] == score["planted_incidents"] == 10
    assert score["missed_rule_ids"] == []
    assert len(score["false_alert_rule_ids"]) == 1
    assert score["precision"] == 10 / 11
    assert score["false_alerts_per_10000_benign_events"] == 10000 / 50943
    assert score["near_miss_chains"] == 181
    assert score["false_alerted_near_miss_chains"] == 1


def test_wrong_click_for_right_rule_is_not_a_correct_finding():
    results = [{"click_id": "unrelated", "grant_id": "grant", "rule_id": "rule"}]
    score = score_findings(1, 10, {("click", "grant", "rule")}, results)
    assert score["confirmed_findings"] == 0
    assert score["false_alert_rule_ids"] == score["missed_rule_ids"] == ["rule"]
