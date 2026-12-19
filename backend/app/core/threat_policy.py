"""Bounded, deterministic triage of actual classifier outputs, never attack proof.

Source-time windows use capture timestamps. CSV uses row windows, never an
invented packet rate. State is JSON persisted in the SAME DB transaction as
observations/events, so rollback cannot consume evidence or create duplicates.
"""

import math
import uuid

from file_manager import ID_TO_LABEL

VERSION = 'wifi-triage-v2'
MIN_SCORE = .80
MIN_COVERAGE = .20
MIN_SAMPLES = 3
TIME_WINDOW = 10
TIME_GAP = 30
ROW_WINDOW = 100
ROW_GAP = 300
SAMPLE_LIMIT = 12
# A rule hit is one deterministic statement about two observed frames, not a
# statistical cluster. Waiting for three of them would suppress a single real
# evil-twin advertisement that only appears once.
MIN_RULE_SAMPLES = 1
RANK = {'low': 0, 'medium': 1, 'high': 2}


def policy_info():
    return {'version': VERSION,
            'rule_based': {'minimum_samples': MIN_RULE_SAMPLES,
                           'semantics': 'Deterministic address-relationship assertion, not a classifier score'}, 'minimum_score': MIN_SCORE, 'minimum_coverage': MIN_COVERAGE,
            'minimum_samples': MIN_SAMPLES, 'source_time_window_seconds': TIME_WINDOW,
            'source_time_episode_gap_seconds': TIME_GAP, 'csv_row_window': ROW_WINDOW,
            'csv_row_episode_gap': ROW_GAP, 'medium_window_samples': 10,
            'high_window_samples': 50, 'high_mean_score': .9, 'high_mean_coverage': .5,
            'evidence_samples_per_event': SAMPLE_LIMIT, 'csv_maximum_priority': 'medium',
            'semantics': 'Heuristic review priority; uncalibrated classifier scores; not a confirmed attack',
            'grouping': 'Separate session, mode and classifier category; no inferred device identity'}


def initial_state(kind):
    return {'version': VERSION, 'basis': 'source_rows' if kind == 'csv' else 'source_time',
            'last_row': 0, 'last_kinds': (), 'last_time': None, 'classes': {},
            'counts': {'observed': 0, 'eligible': 0, 'below_policy': 0, 'invalid_source_time': 0,
                       'nonmonotonic_source_time': 0, 'duplicate_rows_ignored': 0, 'events_created': 0}}


def _sample(row):
    return {key: row.get(key) for key in ('source_row', 'source_timestamp', 'timestamp', 'class_id', 'bssid', 'ssid',
                                         'predicted_label', 'prediction_score', 'feature_coverage', 'available_features',
                                         'rule_id', 'rule_name')}


def _accumulate(event, samples, window_count):
    for row in samples:
        event['sample_count'] += 1
        event['score_sum'] += row.get('prediction_score') or 1.
        event['coverage_sum'] += row.get('feature_coverage') or 1.
        event['score_min'] = min(event['score_min'], row.get('prediction_score') or 1.)
        event['coverage_min'] = min(event['coverage_min'], row.get('feature_coverage') or 1.)
        event['last_source_row'] = row['source_row']
        event['last_source_timestamp'] = row['source_timestamp']
        event['last_observed_at'] = row['timestamp']
        event['samples'].append(_sample(row))
        if len(event['samples']) > SAMPLE_LIMIT:
            event['samples'].pop(3)  # first threshold evidence + nine most recent
    event['peak_window_count'] = max(event['peak_window_count'], window_count)
    mean_score = event['score_sum'] / event['sample_count']
    mean_coverage = event['coverage_sum'] / event['sample_count']
    if event.get('origin') == 'rule_based':
        # Normalise to a list: an in-flight state loaded from an earlier build
        # may still hold a set, which the JSON writer cannot encode.
        seen = list(event.get('rule_severities') or [])
        current = event.get('rule_severity') or 'medium'
        if current not in seen:
            seen.append(current)
        event['rule_severities'] = seen
        priority = max(seen, key=lambda name: RANK.get(name, 0))
    else:
        priority = 'medium' if event['peak_window_count'] >= 10 else 'low'
        if event['basis'] == 'source_time' and event['peak_window_count'] >= 50 and mean_score >= .9 and mean_coverage >= .5:
            priority = 'high'
    if RANK[priority] > RANK[event['policy_severity']]:
        event['policy_severity'] = priority
        event['priority_evidence'] = {'peak_window_count': event['peak_window_count'],
                                      'sample_count': event['sample_count'], 'mean_score': mean_score,
                                      'mean_coverage': mean_coverage, 'observed_at': event['last_observed_at']}


def feed(state, records):
    """Return changed event snapshots and exact qualifying source-row members.

    At most 512 input rows; three active category states; three pending rows per
    category, twelve samples per event. No packet bytes or whole-file retention.
    Repeated source rows cannot increment an episode twice.
    """
    if len(records) > 512:
        raise ValueError('Policy input is limited to 512 rows')
    changes = {}
    for row in records:
        source_row = row['source_row']
        # A rule assertion and a model prediction can share one source frame.
        # Reject a repeated (row, kind) pair, not the row itself, or whichever
        # arrives second would be silently dropped.
        # Two different rules may fire on one frame, and an address rule may
        # fire on a frame the model also scored. Identity is (row, kind), so
        # neither case loses evidence while a true repeat is still ignored.
        kind = 'rule:' + str(row.get('rule_id')) if row.get('rule_id') else 'model'
        if source_row < state['last_row']:
            state['counts']['duplicate_rows_ignored'] += 1
            continue
        if source_row == state['last_row'] and kind in state.setdefault('last_kinds', ()):
            state['counts']['duplicate_rows_ignored'] += 1
            continue
        # A list, not a set: this state is JSON-persisted between transactions.
        kinds = list(state.get('last_kinds') or [])
        if source_row != state['last_row']:
            state['last_row'] = source_row
            state['last_kinds'] = [kind]
        elif kind not in kinds:
            state['last_kinds'] = kinds + [kind]
        state['counts']['observed'] += 1
        if state['basis'] == 'source_time':
            try:
                coordinate = float(row['source_timestamp'])
                if not math.isfinite(coordinate) or not 0 <= coordinate <= 1e12:
                    raise ValueError('Invalid timestamp')
            except (ValueError, TypeError, OverflowError):
                state['counts']['invalid_source_time'] += 1
                continue
            if state['last_time'] is not None and coordinate < state['last_time']:
                state['counts']['nonmonotonic_source_time'] += 1
                continue
            state['last_time'] = coordinate
            width, gap = TIME_WINDOW, TIME_GAP
        else:
            coordinate = source_row - 1
            width, gap = ROW_WINDOW, ROW_GAP
        rule_id = row.get('rule_id')
        if rule_id:
            # A rule hit carries no classifier score and is not gated by one.
            state['counts']['eligible'] += 1
            # Distinct BSSID/SSID pairs are distinct findings even under one
            # rule, or a capture with four unrelated networks would report one.
            category = f"rule:{rule_id}:{row.get('bssid')}:{row.get('ssid')}"
            slot = state['classes'].setdefault(category, {'bucket': 0, 'window_count': 1,
                                                         'last_coordinate': coordinate, 'pending': [],
                                                         'event': None, 'rule': True})
            if slot.get('event') is not None:
                # One advertisement pattern is one finding; later hits are evidence, not new alerts.
                _accumulate(slot['event'], [row], slot['window_count'])
                changed = changes.setdefault(slot['event']['id'], {'event': slot['event'], 'members': []})
                changed['members'].append(source_row)
                continue
            event = {'id': uuid.uuid4().hex, 'class_id': row.get('class_id') or 2,
                     'predicted_label': row.get('predicted_label') or 'impersonation',
                     'basis': 'address_rule', 'origin': 'rule_based', 'rule_id': rule_id,
                     'rule_name': row.get('rule_name'), 'rule_severity': row.get('rule_severity'),
                     'rule_severities': [row.get('rule_severity') or 'medium'],
                     'sample_count': 0, 'score_sum': 0., 'coverage_sum': 0.,
                     'score_min': 1., 'coverage_min': 1., 'peak_window_count': 1,
                     'first_source_row': row['source_row'],
                     'first_source_timestamp': row.get('source_timestamp'),
                     'first_observed_at': row.get('timestamp'), 'policy_severity': 'low',
                     'first_bssid': row.get('bssid'), 'first_ssid': row.get('ssid'),
                     'samples': [], 'priority_evidence': {'minimum_samples': MIN_RULE_SAMPLES,
                                                          'rule_id': rule_id, 'rule_name': row.get('rule_name')}}
            slot['event'] = event
            state['counts']['events_created'] += 1
            _accumulate(event, [row], 1)
            changes.setdefault(event['id'], {'event': event, 'members': []})['members'].append(source_row)
            continue
        score, coverage = row.get('prediction_score'), row.get('feature_coverage')
        if (row.get('class_id') not in (1, 2, 3) or row.get('status') != 'predicted'
                or score is None or not math.isfinite(score) or score < MIN_SCORE
                or coverage is None or not math.isfinite(coverage) or coverage < MIN_COVERAGE):
            state['counts']['below_policy'] += 1
            continue
        state['counts']['eligible'] += 1
        category = str(row['class_id'])
        bucket = int(coordinate // width)
        slot = state['classes'].setdefault(category, {'bucket': bucket, 'window_count': 0,
                                                    'last_coordinate': None, 'pending': [], 'event': None})
        if slot['last_coordinate'] is not None and coordinate - slot['last_coordinate'] > gap:
            slot.update(event=None, pending=[], window_count=0)
        if bucket != slot['bucket']:
            slot.update(bucket=bucket, window_count=0, pending=[])
        slot['last_coordinate'] = coordinate
        slot['window_count'] += 1
        members = [row]
        if slot['event'] is None:
            slot['pending'].append(_sample(row))
            if len(slot['pending']) < MIN_SAMPLES:
                continue
            members = slot['pending']
            first = members[0]
            slot['event'] = {'id': uuid.uuid4().hex, 'class_id': row['class_id'],
                             'predicted_label': ID_TO_LABEL[row['class_id']], 'basis': state['basis'],
                             'sample_count': 0, 'score_sum': 0., 'coverage_sum': 0.,
                             'score_min': 1., 'coverage_min': 1., 'peak_window_count': 0,
                             'first_source_row': first['source_row'], 'first_source_timestamp': first['source_timestamp'],
                             'first_observed_at': first['timestamp'], 'policy_severity': 'low',
                             'first_bssid': first.get('bssid'), 'first_ssid': first.get('ssid'),
                             'samples': [], 'priority_evidence': {'minimum_samples': MIN_SAMPLES,
                                                                  'minimum_score': MIN_SCORE, 'minimum_coverage': MIN_COVERAGE}}
            slot['pending'] = []
            state['counts']['events_created'] += 1
        event = slot['event']
        _accumulate(event, members, slot['window_count'])
        changed = changes.setdefault(event['id'], {'event': event, 'members': []})
        changed['members'].extend(item['source_row'] for item in members)
    return list(changes.values())
