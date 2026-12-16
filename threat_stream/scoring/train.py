"""Train and calibrate both baseline models using explicit UTC time boundaries."""
import pandas as pd

from . import model


def train(records, calibration_start: str, calibration_end: str) -> dict:
    start, end = pd.to_datetime([calibration_start, calibration_end], utc=True, format="ISO8601")
    if start >= end:
        raise ValueError("Calibration end must be later than calibration start")

    events = model.events_from_records(records)
    baseline = events.loc[events["event_time"] < start]
    common_ports = model.learn_common_ports(baseline)
    features = {
        "network": model.build_network_features(events, common_ports),
        "endpoint": model.build_endpoint_features(events),
    }
    bundle = {"common_ports": common_ports, "window": model.WINDOW}
    for source, frame in features.items():
        training = frame.loc[frame["window_start"] < start]
        calibration = frame.loc[(frame["window_start"] >= start) & (frame["window_start"] < end)]
        if len(training) < 2 or calibration.empty:
            raise ValueError(f"{source} needs at least two training windows and one calibration window")
        bundle[source] = model.AnomalyModel(source).fit(training, calibration)
    return bundle
