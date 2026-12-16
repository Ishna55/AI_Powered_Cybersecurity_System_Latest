"""Create local threat notification records. Delivery is explicit and no fake push is sent."""


def notification_for_result(result):
    level = str(result.get('risk_level', 'Unknown'))
    if level not in ('Medium', 'High'):
        return None

    event_type = str(result.get('event_type', 'threat')).replace('_', ' ').title()
    score = result.get('risk_score', 0)
    title = f"{level} risk: {event_type}"
    body = f"Sentinel AI assessed this activity with a score of {score}/100."
    return title, body
