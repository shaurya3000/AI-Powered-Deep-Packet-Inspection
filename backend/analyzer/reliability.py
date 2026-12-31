"""Advisory triage; deliberately not a calibrated probability or confirmed alert."""
def assess(flow, label, score):
    if flow['packets'] < 3 or flow['duration_seconds'] <= 0:
        return 'Insufficient observation'
    if label == 'Benign':
        return 'Unusual' if flow.get('anomaly') else 'Low model concern'
    if score < .90:
        return 'Uncertain prediction'
    if flow.get('anomaly'):
        return 'Review: both models flagged'
    return 'Review: classifier only'
