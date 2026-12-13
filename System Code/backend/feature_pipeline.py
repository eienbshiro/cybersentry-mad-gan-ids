"""
feature_pipeline.py
--------------------
Turns raw traffic data into the exact ordered numpy array that
MADGANManager.predict() expects, matching config.json's
data_schema.feature_names (currently 18 columns: src_port, dst_port,
proto, duration, ... src_dst_pkt_ratio) in the same order used when the
MAD-GAN scaler was fit.

Two concrete sources are provided:

  CSVFeatureSource   - replays a preprocessed offline dataset (e.g. a
                        held-out TON_IoT split) row by row. Use this
                        first to prove the dashboard end-to-end before
                        touching live traffic.

  LiveFeatureSource  - stub. Fill in `_extract_features()` with your
                        actual flow-feature extraction (e.g. from
                        pyshark/scapy captured packets, or from
                        whatever exports Mininet/your SDN controller
                        produces). This is intentionally left as a stub
                        because that mapping isn't in the uploaded files.

Both sources implement the same interface:

    source.__iter__()  -> yields one row at a time, as a dict
                           {feature_name: value} OR a list/array with one value
                           per config.json feature_name
"""

import csv
import time


class CSVFeatureSource:
    def __init__(self, csv_path, feature_names, delay_seconds=0.0):
        """
        csv_path: path to a CSV whose columns are (a subset of / exactly)
                  feature_names, e.g. an offline TON_IoT test split.
        feature_names: ordered list from MADGANManager.feature_names,
                  used to select & order columns consistently.
        delay_seconds: pause between rows, to simulate a live feed
                  instead of dumping the whole file instantly.
        """
        self.csv_path = csv_path
        self.feature_names = feature_names
        self.delay_seconds = delay_seconds

    def __iter__(self):
        with open(self.csv_path, newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                yield [float(row[name]) for name in self.feature_names]
                if self.delay_seconds:
                    time.sleep(self.delay_seconds)


class LiveFeatureSource:
    """
    STUB. Replace `_extract_features` with real flow-feature extraction.

    Intended usage once implemented:
        source = LiveFeatureSource(feature_names, interface="eth0")
        for row in source:
            ...

    Until then, this raises NotImplementedError so it fails loudly
    instead of silently feeding garbage into the models.
    """

    def __init__(self, feature_names, interface=None):
        self.feature_names = feature_names
        self.interface = interface

    def _extract_features(self, packet_or_flow):
        # TODO: map a captured packet/flow into the config.json feature_names
        # values, in the same order and using the same preprocessing
        # (encoding, scaling inputs) as the training pipeline used to
        # produce the TON_IoT-derived features. This logic lives in
        # whatever notebook/script originally built the training set
        # and isn't part of the uploaded model bundles or UI.
        raise NotImplementedError(
            "LiveFeatureSource._extract_features is a stub. "
            "Port your TON_IoT feature-extraction logic here."
        )

    def __iter__(self):
        raise NotImplementedError(
            "LiveFeatureSource capture loop is a stub. "
            "Wire up packet capture (e.g. pyshark/scapy) or your "
            "Mininet/SDN flow export here, then call _extract_features "
            "on each captured unit."
        )
