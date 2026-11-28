"""Sample the ML-DSA-44 code used by the Trust the Message demo.

Each trial generates a fresh key pair, signs a message, and checks four
verification scenarios against the actual helpers in ``main.py``:

* original message + original signature  -> accepted
* tampered message + original signature  -> rejected
* original message + another public key  -> rejected
* original message + corrupted signature -> rejected

The trial messages span several lengths, so the results also show whether
message size affects signing/verification time.

Run:
    python experiments/crypto_benchmark.py --samples 50

Outputs (under ``experiments/results`` by default):
    crypto_stats.json  full metadata, per-trial measurements, aggregates
    crypto_stats.csv   the per-trial table
"""
from __future__ import annotations

import argparse
import csv
import json
import platform
import random
import statistics
import sys
import time
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import main as demo  # noqa: E402  (the app's real crypto helpers)

# label, target message length in characters
BUCKETS = (
    ("app-default", 47),
    ("short", 256),
    ("medium", 1024),
    ("long", 4096),
    ("document", 16384),
)

TIMINGS = (
    ("keygen", "keygen_ms"),
    ("sign", "sign_ms"),
    ("verify_valid", "verify_valid_ms"),
    ("verify_tampered", "verify_tampered_ms"),
    ("verify_wrong_key", "verify_wrong_key_ms"),
    ("verify_corrupted", "verify_corrupted_ms"),
)

RATES = (
    "valid_accepted",
    "tampered_rejected",
    "wrong_key_rejected",
    "corrupted_rejected",
    "trial_ok",
)

TRIAL_FIELDS = (
    "trial",
    "bucket",
    "target_length",
    "message_length",
    "tampered_length",
    "keygen_ms",
    "sign_ms",
    "verify_valid_ms",
    "verify_tampered_ms",
    "verify_wrong_key_ms",
    "verify_corrupted_ms",
    "public_key_bytes",
    "secret_key_bytes",
    "signature_bytes",
    *RATES,
)


def build_message(length: int) -> str:
    """Repeat the app's default announcement until it reaches ``length``."""
    base = demo.DEFAULT_MESSAGE
    repeats = length // (len(base) + 1) + 1
    return ((base + " ") * repeats)[:length]


def timed(fn):
    start = time.perf_counter_ns()
    result = fn()
    return result, (time.perf_counter_ns() - start) / 1_000_000


def warm_up() -> None:
    public_key, secret_key = demo.make_keys()
    signature = demo.sign_text(secret_key, demo.DEFAULT_MESSAGE)
    demo.verify_text(public_key, demo.DEFAULT_MESSAGE, signature)


def run_trial(index: int, label: str, target_length: int) -> dict:
    message = build_message(target_length)

    (public_key, secret_key), keygen_ms = timed(demo.make_keys)
    signature, sign_ms = timed(lambda: demo.sign_text(secret_key, message))

    valid, verify_valid_ms = timed(
        lambda: demo.verify_text(public_key, message, signature)
    )

    tampered = demo.attacker_add_link(message, {"signature": signature})
    tampered_accepted, verify_tampered_ms = timed(
        lambda: demo.verify_text(public_key, tampered, signature)
    )

    wrong_public_key, _ = demo.make_keys()
    wrong_accepted, verify_wrong_key_ms = timed(
        lambda: demo.verify_text(wrong_public_key, message, signature)
    )

    corrupted = bytearray(signature)
    corrupted[0] ^= 0x01
    corrupted_accepted, verify_corrupted_ms = timed(
        lambda: demo.verify_text(public_key, message, bytes(corrupted))
    )

    return {
        "trial": index,
        "bucket": label,
        "target_length": target_length,
        "message_length": len(message),
        "tampered_length": len(tampered),
        "keygen_ms": round(keygen_ms, 6),
        "sign_ms": round(sign_ms, 6),
        "verify_valid_ms": round(verify_valid_ms, 6),
        "verify_tampered_ms": round(verify_tampered_ms, 6),
        "verify_wrong_key_ms": round(verify_wrong_key_ms, 6),
        "verify_corrupted_ms": round(verify_corrupted_ms, 6),
        "public_key_bytes": len(public_key),
        "secret_key_bytes": len(secret_key),
        "signature_bytes": len(signature),
        "valid_accepted": bool(valid),
        "tampered_rejected": not bool(tampered_accepted),
        "wrong_key_rejected": not bool(wrong_accepted),
        "corrupted_rejected": not bool(corrupted_accepted),
        "trial_ok": (
            bool(valid)
            and not tampered_accepted
            and not wrong_accepted
            and not corrupted_accepted
        ),
    }


def summarize(trials: list[dict]) -> dict:
    timings = {}
    for label, field in TIMINGS:
        values = [trial[field] for trial in trials]
        timings[label] = {
            "mean": statistics.fmean(values),
            "median": statistics.median(values),
            "stdev": statistics.stdev(values) if len(values) > 1 else 0.0,
            "min": min(values),
            "max": max(values),
        }

    rates = {
        rate: sum(bool(trial[rate]) for trial in trials) / len(trials)
        for rate in RATES
    }

    sizes = {
        "public_key_bytes": trials[0]["public_key_bytes"],
        "secret_key_bytes": trials[0]["secret_key_bytes"],
        "signature_bytes": trials[0]["signature_bytes"],
    }

    by_bucket = []
    for label, target in BUCKETS:
        subset = [trial for trial in trials if trial["bucket"] == label]
        if not subset:
            continue
        by_bucket.append(
            {
                "label": label,
                "target_length": target,
                "count": len(subset),
                "message_length_mean": statistics.fmean(
                    trial["message_length"] for trial in subset
                ),
                "sign_ms_mean": statistics.fmean(
                    trial["sign_ms"] for trial in subset
                ),
                "verify_valid_ms_mean": statistics.fmean(
                    trial["verify_valid_ms"] for trial in subset
                ),
            }
        )

    return {
        "count": len(trials),
        "timings_ms": timings,
        "rates": rates,
        "sizes_bytes": sizes,
        "by_bucket": by_bucket,
    }


def write_csv(path: Path, trials: list[dict]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=TRIAL_FIELDS)
        writer.writeheader()
        writer.writerows(trials)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Sample the ML-DSA-44 code used by Trust the Message",
    )
    parser.add_argument("--samples", type=int, default=50)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--out",
        type=Path,
        default=Path(__file__).resolve().parent / "results",
        help="directory for crypto_stats.json / crypto_stats.csv",
    )
    return parser.parse_args(argv)


def run() -> Path:
    args = parse_args()
    if args.samples < 1:
        raise SystemExit("--samples must be at least 1")

    targets = [
        BUCKETS[index % len(BUCKETS)] for index in range(args.samples)
    ]
    random.Random(args.seed).shuffle(targets)

    warm_up()

    trials = [
        run_trial(index + 1, label, length)
        for index, (label, length) in enumerate(targets)
    ]

    results = {
        "meta": {
            "generated_at": datetime.now(timezone.utc).isoformat(
                timespec="seconds"
            ),
            "samples": args.samples,
            "seed": args.seed,
            "algorithm": "ML-DSA-44",
            "pqcrypto_version": version("pqcrypto"),
            "python": platform.python_version(),
            "platform": platform.platform(),
            "source": (
                "main.py: make_keys, sign_text, verify_text, "
                "attacker_add_link"
            ),
            "message_note": (
                "Messages repeat the app's DEFAULT_MESSAGE up to the "
                "bucket length; tampering uses the app's fake-link helper."
            ),
            "timing_note": (
                "One perf_counter_ns measurement per operation per trial."
            ),
        },
        "buckets": [
            {"label": label, "target_length": length}
            for label, length in BUCKETS
        ],
        "trials": trials,
        "summary": summarize(trials),
    }

    args.out.mkdir(parents=True, exist_ok=True)
    json_path = args.out / "crypto_stats.json"
    csv_path = args.out / "crypto_stats.csv"
    json_path.write_text(
        json.dumps(results, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    write_csv(csv_path, trials)

    summary = results["summary"]
    print(f"Ran {len(trials)} trials -> {json_path}")
    print(f"Per-trial table        -> {csv_path}")
    for label, field in TIMINGS:
        stats = summary["timings_ms"][label]
        print(
            f"  {label:<18} mean={stats['mean']:8.3f} ms  "
            f"median={stats['median']:8.3f} ms  "
            f"stdev={stats['stdev']:7.3f} ms"
        )
    for rate in RATES:
        print(f"  {rate:<18} {summary['rates'][rate] * 100:6.1f}%")

    return json_path


if __name__ == "__main__":
    run()
