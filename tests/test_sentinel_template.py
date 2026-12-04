import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]
SETTINGS = {"acceptedDomains": ["LAB.INVALID"], "managedRanges": ["192.0.2.0/24"],
            "trustedAsns": [64512], "approvedApps": []}


def render(settings, tmp_path):
    config, output = tmp_path / "settings.json", tmp_path / "rules.json"
    config.write_text(json.dumps(settings), encoding="utf-8")
    return subprocess.run([sys.executable, str(ROOT / "scripts/sentinel_template.py"), str(config), str(output)],
                          capture_output=True, text=True), output


def test_all_rules_render_with_tenant_settings_and_stable_ids(tmp_path):
    result, output = render(SETTINGS, tmp_path)
    assert result.returncode == 0, result.stderr
    rules = json.loads(output.read_bytes())["resources"]
    assert len({rule["name"] for rule in rules}) == 4
    for rule in rules:
        fields = rule["properties"]
        assert fields["enabled"] is False and fields["queryFrequency"] == "PT1H"
        assert fields["queryPeriod"] == "P3D" and fields["entityMappings"]
        assert fields["customDetails"]["SourceRecord"] in fields["query"]
        assert fields["techniques"] and fields["triggerOperator"] == "GreaterThan"
    kql = "\n".join(r["properties"]["query"] for r in rules)
    assert 'let acceptedDomains = dynamic(["lab.invalid"])' in kql
    assert 'let managedRanges = dynamic(["192.0.2.0/24"])' in kql


@pytest.mark.parametrize("bad", [{"managedRanges": []}, {"trustedAsns": ["64512"]}, {"acceptedDomains": ["*.invalid"]}])
def test_invalid_configuration_stops_before_writing(tmp_path, bad):
    result, output = render(SETTINGS | bad, tmp_path)
    assert result.returncode != 0 and not output.exists()


def test_reworded_placeholder_stops_the_render(tmp_path, monkeypatch):
    # Without this check the device rule would deploy with an empty network list and never match.
    spec = importlib.util.spec_from_file_location("sentinel_template", ROOT / "scripts/sentinel_template.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert len(module.template(SETTINGS)["resources"]) == 4
    shutil.copytree(ROOT / "detections", tmp_path / "detections")
    rule = tmp_path / "detections/device-token/rule.yaml"
    text = rule.read_text(encoding="utf-8")
    assert "let managedRanges = dynamic([]);" in text
    rule.write_text(text.replace("let managedRanges = dynamic([]);", "let managedRanges=dynamic([]);"), encoding="utf-8")
    monkeypatch.setattr(module, "ROOT", tmp_path)
    with pytest.raises(ValueError, match="managedRanges"):
        module.template(SETTINGS)
