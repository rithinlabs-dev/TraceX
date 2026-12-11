# TraceX SOC - Architecture

```
 CSV / JSON / JSONL files ──► ingest.py ──► Event objects (+ quality_flags, raw_event kept)
 assets.csv (optional) ─────► entities.py ─► EntityResolver (host/IP/user normalisation)
                                   │
                                   ▼
                            correlate.py ──► Relationships (kind, confidence, reasons, observed|inferred)
                                   │               PROCESS_PARENT, NET_CONNECTION, REMOTE_AUTH,
                                   │               REMOTE_AUTH_FAILURE, AUTH_SESSION_PROCESS, DNS_RESOLVE_CONNECT
                                   ▼
                  baseline.py (first N hours = "normal")
                                   │
                    attack.py ◄────┴────► lateral.py
          (versioned mapping rules,        (candidate hops, additive named signals,
           detectors → Indicators)          taint propagation, suppression, chain links)
                                   │
                                   ▼
              reconstruct.py: host status → timeline → ATT&CK stages → incidents + entry point
                                   ▼
                       risk.py: explainable next-target ranking (per incident)
                                   ▼
        graph.py (NetworkX + vis-network HTML) · report.py (MD/JSON) · storage.py (SQLite) · app.py (Streamlit)
```
`pipeline.analyze_events` runs the whole chain; `evaluate.py` + `synthetic.py` provide reproducible scenarios and metrics.

## Key design rules (and where they are enforced)
| Rule | Where |
|---|---|
| Malformed records are flagged, never dropped; raw record preserved | `ingest.parse_records` (`quality_flags`, `raw_event`) |
| Shared username or IP alone never links hosts | `correlate.py` only links via records naming both endpoints or time-bounded follow-up evidence; tested in `test_correlate.py` |
| Ambiguous / sensor-view IPs are not resolved | `EntityResolver.learn` |
| Every relationship has reasons + interpretable confidence | noisy-OR over named components (`util.combine_noisy_or`) |
| Observed ≠ inferred | `Relationship.evidence_status`, `Indicator.status`, timeline/graph/report keep both labels |
| No invented ATT&CK mappings | `data/attack_mapping.json` (versioned); tactic-only rules have `technique_id: null`; command-line rules need a command line |
| Benign remote logons do not alert | additive score vs `alert_threshold`; suppressed items listed with signals |
| Baseline gating | `Baseline.is_novel` returns `None` when <N hours of data; novelty signals then do not fire |
| Failed logons = attempt, not compromise | `LateralAlert.outcome == attempt_failed`; host not promoted |
| Predictions are not compromises | risk output labelled "Predicted next target (not confirmed)", dotted purple edges, score documented as a non-probability |
| Telemetry gaps are surfaced | `LateralAlert.telemetry_gaps`, hosts without telemetry flagged |

## Scoring summary
* **Correlation confidence**: `1 - Π(1 - cᵢ)` over independent components (e.g. source IP resolved .30, network corroboration .30/.15, follow-up on destination .15, remote-exec artifact .20).
* **Lateral hop score**: sum of named signal weights (config `lateral_weights`), clipped to [0, 1]; severity from score, capped below `critical` for unconfirmed (inferred) hops.
* **Host status**: `confirmed` (observed high-confidence evidence), `probable` (inferred hop above threshold), `suspected` (weak), `no_evidence`.
* **Next-target index**: weighted mean of 5 factors in [0,1] (connectivity from affected hosts, suspicious authentication, graph proximity, compromised-identity reach, asset criticality); weights renormalised over factors that have data. Candidate must have at least one evidence factor beyond criticality.

## Data model
`Event`: event_id, timestamp (UTC), host_id, username, event_type, source_ip, destination_ip, process_id, parent_process_id, process_name, domain, event_outcome, raw_event, plus extension fields (logon_type, command_line, destination_port, bytes_out, quality_flags, …).

## Extending
* New log source: add aliases in `schema.ALIASES` and a branch in `ingest.parse_records`.
* New ATT&CK rule: add an entry to `data/attack_mapping.json` and, if needed, a detector in `attack.DETECTORS`.
* Tune thresholds: `tracex/config.py` or the sidebar in the app.
