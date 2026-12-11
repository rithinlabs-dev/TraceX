# HUD architecture

TraceX runs as a two-layer command interface. Nothing here replaces analysis logic: every result comes from the
`tracex/` pipeline.

| Layer | File | Responsibility |
|---|---|---|
| Main HUD | `tracex_ui/banyan.py`, `tracex_ui/banyan_scene.html` | The constellation: one node per feature, live figures on hover, click or Enter to **select**. Hover never changes state. |
| Side HUD | `tracex_ui/hud.py` | Contextual console: **Data source**, **Conditions** (per feature), **Execution**. |
| Shell | `app.py` | Wires the two layers, runs the analysis, renders the active feature's existing page as the results area. |
| Look | `tracex_ui/theme.py` | Palette, panel material and entrance animation. |

## State (all in `st.session_state["hud"]`)

* `active` / `open`: the one selected feature and whether the side HUD is shown. `close()` clears both; selecting any node reopens it.
* `cfg`: **staged** settings that the controls show. `applied_cfg` / `applied_inputs`: what the last Run committed. The analysis only ever uses the applied values, so editing a control never silently re-runs anything, and the console says "Unapplied changes" until you press Run.
* `src`, `files`, `asset`, `seed`, `loss`, `scale`: the data source. Because widgets are rebuilt from this dict, settings and datasets survive switching features and closing/reopening the console.

## How a click travels

Node click (or Enter) in the constellation iframe -> the iframe clicks the native Streamlit shortcut button with the same label
(`root_<page>`) -> `hud.select(page)` -> rerun -> `app.py` renders the hidden marker `.tx-hud[data-label]` -> the constellation polls it and lights the node.
The shortcut buttons remain a keyboard / screen-reader / no-animation way to select every feature.

## Data sources (all real)

* **Bundled sample scenario**: `data/sample`.
* **Generate new scenario**: `tracex.synthetic.generate(seed, telemetry_loss, benign_scale)` into a temporary directory, then the normal pipeline.
* **Upload**: CSV / JSON / JSONL, validated by `hud.inspect_upload` (type, empty, size limit, UTF-8, parse errors) with name, size, rows, columns and a 5-row preview. Choosing files again replaces the dataset; "Clear dataset" removes it.

## Conditions

`hud.COND` lists, per feature, only fields that exist on `tracex.config.Config` (a test enforces this). Features with no analysis parameters
(ATT&CK, Report) say so instead of showing decorative controls.

## Tests

`pytest -q` runs everything. `tests/test_streamlit_app.py` drives the real app with Streamlit's AppTest (selection, per-feature
controls, persistence, close/reopen, generated scenario, upload validation). The constellation canvas and its iframe bridge are browser-only
and must be checked by hand.
