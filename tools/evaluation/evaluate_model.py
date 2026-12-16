"""Compare anomaly and fused scores on the held-out synthetic day."""
import pandas as pd
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    precision_score,
    recall_score,
    roc_auc_score,
)

from threat_stream.__main__ import DEFAULT_CONFIG
from threat_stream.detection.pipeline import DetectionPipeline
from threat_stream.ingestion.baseline import generate
from threat_stream.scoring.scenarios import build_scenarios
from threat_stream.scoring.train import train
from threat_stream.scoring.windows import score


def main():
    baseline = generate()
    bundle = train(baseline, "2026-10-29", "2026-10-30")
    scenarios, labels = build_scenarios()
    detector = DetectionPipeline.from_config(DEFAULT_CONFIG)
    scored = score(baseline + scenarios, bundle, detector)
    held_out = scored.loc[scored["window_start"] >= pd.Timestamp("2026-10-30", tz="UTC")].copy()
    held_out["positive"] = False
    step = pd.Timedelta(bundle["window"])
    for label in labels.itertuples():
        matches = (held_out["entity"].eq(label.entity) & (held_out["window_start"] < label.end)
                   & (held_out["window_start"] + step > label.start))
        held_out.loc[matches, "positive"] = True

    print(f"Held-out synthetic windows {len(held_out):,}, labelled positive {held_out['positive'].sum():,}")
    actual = held_out["positive"]
    for name, signal, cutoff in (
        ("Anomaly", "anomaly_100", 50),
        ("Fused", "threat_score", 50.01),
    ):
        values = held_out[signal]
        predicted = values >= cutoff
        true_negative, false_positive, _, _ = confusion_matrix(actual, predicted, labels=[False, True]).ravel()
        false_positive_rate = false_positive / (true_negative + false_positive)
        print(
            f"{name}: ROC AUC {roc_auc_score(actual, values):.3f}, "
            f"average precision {average_precision_score(actual, values):.3f}, "
            f"precision {precision_score(actual, predicted, zero_division=0):.3f}, "
            f"recall {recall_score(actual, predicted):.3f}, false-positive rate {false_positive_rate:.2%}"
        )


if __name__ == "__main__":
    main()
