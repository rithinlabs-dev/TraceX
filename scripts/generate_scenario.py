"""Regenerate the fictional sample scenario: python scripts/generate_scenario.py [--seed 42] [--loss 0.0]"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tracex.config import SAMPLE_DIR  # noqa: E402
from tracex.synthetic import generate  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--seed", type=int, default=42)
ap.add_argument("--loss", type=float, default=0.0, help="fraction of events randomly dropped (0-1)")
ap.add_argument("--scale", type=float, default=1.0, help="benign activity multiplier")
ap.add_argument("--out", default=str(SAMPLE_DIR))
a = ap.parse_args()
t = generate(a.seed, a.loss, a.scale, Path(a.out))
print(f"wrote scenario to {a.out}: {len(t['attack_event_ids'])} labelled attack events (seed={a.seed}, loss={a.loss})")
