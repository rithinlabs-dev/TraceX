"""Tests for the HUD interaction system (constellation + contextual side HUD).

Streamlit's AppTest drives the real app.py: clicks go through the same on_click callbacks the browser uses.
The constellation canvas itself is browser-only; its click is forwarded to the native shortcut buttons, which
is what these tests press.
"""
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from tracex.config import Config
from tracex_ui import ROOTS, hud

APP = str(Path(__file__).resolve().parents[1] / "app.py")
PAGES = [p for _, p in ROOTS]


def _app():
    return AppTest.from_file(APP, default_timeout=90).run()


def _state(app):
    return app.session_state["hud"]


def _pick(app, page):
    return app.button(key=f"root_{page}").click().run()


def _analysed(app):
    app = app.button(key="hud_run").click().run()
    assert not app.exception
    return app


# --------------------------------------------------------------------------- default console
def test_loads_with_default_console_and_every_feature_node():
    app = _app()
    assert not app.exception
    S = _state(app)
    assert S["active"] is None and S["open"] is True
    assert {b.key for b in app.button if b.key and b.key.startswith("root_")} == {f"root_{p}" for p in PAGES}
    assert app.button(key="hud_run").label == "Run Investigation"
    assert not any("Events analysed" in m.value for m in app.markdown)      # nothing is shown before an analysis


def test_run_analyses_the_dataset_and_shows_real_results():
    app = _analysed(_app())
    S = _state(app)
    assert S["active"] == "Overview"                                         # running from the default console opens Overview
    assert S["status"][0] == "ok" and S["status"][1].startswith("Done:")
    assert any("Events analysed" in m.value for m in app.markdown)
    assert any(s.value.startswith("Done:") for s in app.success)


# --------------------------------------------------------------------------- feature-specific side HUD
def test_each_feature_opens_its_own_console_without_leaving_the_page():
    app = _analysed(_app())
    for page in PAGES:
        app = _pick(app, page)
        assert not app.exception, page
        assert _state(app)["active"] == page and _state(app)["open"]
        assert app.button(key="hud_run").label == hud.RUN[page]
        want = {f"c_{page}_{spec[0]}" for spec in hud.COND.get(page, [])}
        have = {w.key for w in list(app.slider) + list(app.number_input) + list(app.checkbox) + list(app.text_input)
                if w.key and w.key.startswith("c_")}
        assert have == want, page


def test_controls_differ_between_features():
    app = _pick(_analysed(_app()), "Lateral movement")
    assert any(s.key == "c_Lateral movement_infrastructure_port_factor" for s in app.slider)
    app = _pick(app, "Next targets")
    assert not any(s.key and s.key.startswith("c_Lateral movement") for s in app.slider)
    assert any(n.key == "c_Next targets_risk_top_n" for n in app.number_input)


def test_settings_survive_switching_features():
    app = _pick(_analysed(_app()), "Lateral movement")
    app = app.slider(key="c_Lateral movement_alert_threshold").set_value(0.6).run()
    assert _state(app)["cfg"]["alert_threshold"] == 0.6
    app = _pick(app, "Overview")
    assert app.slider(key="c_Overview_alert_threshold").value == 0.6
    app = _pick(app, "Lateral movement")
    assert app.slider(key="c_Lateral movement_alert_threshold").value == 0.6


def test_changes_only_apply_when_run_is_pressed():
    app = _pick(_analysed(_app()), "Lateral movement")
    app = app.slider(key="c_Lateral movement_alert_threshold").set_value(0.9).run()
    assert _state(app)["applied_cfg"]["alert_threshold"] != 0.9              # staged, not applied
    assert any("Unapplied changes" in c.value for c in app.caption)
    app = app.button(key="hud_run").click().run()
    assert _state(app)["applied_cfg"]["alert_threshold"] == 0.9
    assert not app.exception


# --------------------------------------------------------------------------- open / close
def test_close_returns_to_the_main_hud_and_selecting_reopens():
    app = _pick(_analysed(_app()), "Graph")
    app = app.button(key="hud_close").click().run()
    S = _state(app)
    assert S["active"] is None and S["open"] is False
    assert not any(b.key == "hud_run" for b in app.button)                   # side HUD is gone
    assert any(b.key == "hud_reopen" for b in app.button)
    app = _pick(app, "Incidents")
    assert _state(app)["active"] == "Incidents" and _state(app)["open"]
    assert any(b.key == "hud_run" for b in app.button)


def test_reopen_button_restores_the_default_console():
    app = _app().button(key="hud_close").click().run()
    app = app.button(key="hud_reopen").click().run()
    assert _state(app)["open"] and _state(app)["active"] is None


# --------------------------------------------------------------------------- data sources
def test_generated_synthetic_scenario_runs_through_the_real_pipeline():
    app = _app()
    app = app.selectbox(key="hud_synth").select("Generate new scenario").run()
    S = _state(app)
    assert S["src"][0] == "synthetic"
    app = _analysed(app)
    assert _state(app)["applied_inputs"][0] == "synthetic"
    assert any("Events analysed" in m.value for m in app.markdown)


def test_upload_mode_without_files_disables_run():
    app = _app()
    app = app.radio(key="hud_mode").set_value("Upload").run()
    assert not app.exception
    assert app.button(key="hud_run").disabled
    assert any("dataset" in w.value.lower() for w in app.warning)


# --------------------------------------------------------------------------- pure helpers (no browser needed)
def test_controls_map_to_real_config_fields():
    fields = set(Config().to_dict())
    for page, spec in hud.COND.items():
        for s in spec:
            assert s[0] in fields, (page, s[0])


def test_every_feature_has_a_run_label():
    assert set(hud.RUN) == set(PAGES)


def test_inspect_upload_accepts_a_valid_csv_and_detects_asset_inventories():
    r = hud.inspect_upload("assets.csv", b"host_id,ip,role,criticality\nH1,10.0.0.1,workstation,2\n")
    assert r["ok"] and r["rows"] == 1 and r["asset"] and [c for c, _ in r["columns"]][0] == "host_id"
    r = hud.inspect_upload("auth.csv", b"timestamp,host_id\n2026-03-01T00:00:00Z,H1\n")
    assert r["ok"] and not r["asset"]


@pytest.mark.parametrize("name,data,fragment", [
    ("notes.txt", b"hello", "Unsupported"),
    ("empty.csv", b"  \n", "empty"),
    ("bad.csv", b"\xff\xfe\x00\x01", "UTF-8"),
    ("bad.json", b"{not json", "parse"),
    ("header_only.csv", b"a,b,c\n", "No data"),
    ("huge.csv", b"a" * (hud.MAX_BYTES + 1), "limit"),
])
def test_inspect_upload_gives_helpful_errors(name, data, fragment):
    r = hud.inspect_upload(name, data)
    assert not r["ok"] and fragment in r["error"]


def test_ground_truth_files_are_recognised_and_skipped():
    r = hud.inspect_upload("ground_truth.json", b'{"incidents": [{"id": 1}]}')
    assert r["ok"] and r["skip"]
