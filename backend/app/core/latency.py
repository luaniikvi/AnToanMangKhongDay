"""Bounded measured pipeline latency; no wall/source-clock subtraction.

Totals/min/mean/max cover all observed samples. Quantiles describe only the
last 512 measurements; this distinction remains explicit in persisted/API data.
"""

from collections import deque
import math
from statistics import median


class Measurements:
    def __init__(self, maximum=512):
        self.values = deque(maxlen=maximum)
        self.count = 0
        self.total = 0.
        self.minimum = None
        self.maximum = None
        self.invalid = 0

    def add(self, value):
        if not math.isfinite(value) or value < 0:
            self.invalid += 1
            return
        self.values.append(value)
        self.count += 1
        self.total += value
        self.minimum = value if self.minimum is None else min(value, self.minimum)
        self.maximum = value if self.maximum is None else max(value, self.maximum)

    def describe(self):
        ordered = sorted(self.values)
        def quantile(fraction):
            return ordered[max(0, math.ceil(len(ordered)*fraction)-1)] if ordered else None
        return {'samples':self.count, 'min_ms':self.minimum, 'mean_ms':self.total/self.count if self.count else None,
                'max_ms':self.maximum, 'recent_samples':len(ordered), 'recent_limit':self.values.maxlen,
                'recent_median_ms':median(ordered) if ordered else None, 'recent_p95_ms':quantile(.95),
                'invalid_measurements':self.invalid}


class PipelineLatency:
    def __init__(self):
        self.prediction = Measurements()
        self.persistence = Measurements()
        self.schedule_lag = Measurements()

    def observe(self, observed_at, predicted_at, persisted_at, scheduled_due=None):
        due = scheduled_due if scheduled_due is not None else [None]*len(observed_at)
        if len(observed_at) != len(due):
            raise ValueError('Timing records must match observations')
        for arrival, target in zip(observed_at, due):
            self.prediction.add((predicted_at-arrival)*1000)
            self.persistence.add((persisted_at-arrival)*1000)
            if target is not None:
                self.schedule_lag.add((arrival-target)*1000)

    def describe(self, mode):
        return {'clock':'process_monotonic',
                'observation_boundary':'Complete PCAP record received from Dumpcap pipe' if mode=='live' else 'Frame released by Replay scheduler',
                'prediction_ready':self.prediction.describe(), 'persisted_result':self.persistence.describe(),
                'replay_schedule_lag':self.schedule_lag.describe(),
                'scope':'Measured application buffering/extraction/inference/storage; excludes driver/radio delay and alert evidence-window collection. Recent quantiles use at most 512 actual samples. Replay is not Live.'}
