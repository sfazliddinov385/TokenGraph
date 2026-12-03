from datetime import timedelta
from tokengraph.signals import BehaviorCapture, SAMPLE, detect


def rules(capture):
    return {r["rule"]: r["evidence"] for r in detect(capture)}


def test_independent_device_and_approved_changes():
    capture = BehaviorCapture.read(SAMPLE)
    capture.events = [r for r in capture.events if r.kind != "download"]
    assert rules(capture) == {"device_code": ["DC-1"], "oauth_grant": ["GR-1"], "app_credential": ["KEY-1"]}


def test_distinct_files_out_of_order_exact_window_and_no_cross_session():
    capture = BehaviorCapture.read(SAMPLE)
    capture.events.reverse()
    original = rules(capture)
    assert original["first_party_refresh"] == ["RT-1", *original["download_burst"]]
    by_id = {r.id: r for r in capture.events}
    by_id["DL-5"].time = by_id["DL-1"].time + timedelta(minutes=10)
    assert "download_burst" in rules(capture) and "first_party_refresh" not in rules(capture)
    by_id["DL-5"].time += timedelta(microseconds=1)
    assert "download_burst" not in rules(capture)
    by_id["DL-5"].time = by_id["DL-4"].time
    by_id["DL-5"].session = "other"
    assert "download_burst" not in rules(capture)


def test_repeated_file_and_refresh_after_download_are_controls():
    capture = BehaviorCapture.read(SAMPLE)
    found = {r.id:r for r in capture.events}
    found["RT-1"].time = found["DL-2"].time
    assert "first_party_refresh" not in rules(capture)
    found["DL-5"].resource = found["DL-2"].resource
    assert "download_burst" not in rules(capture)
