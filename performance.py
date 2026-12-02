"""Historical ticket SLA statistics, calculated from source timestamps."""
from collections import Counter
from datetime import timedelta
from statistics import mean
from engine import SCOPE, NOW, dt


def ticket_metrics(data):
    counts=Counter();daily=Counter();durations=[]
    for call in data.calls:
        if call['request_type'] not in SCOPE:continue
        ticket=data.tickets.get(call['call_id'],{})
        counts['total']+=1
        try:
            opened=dt(ticket['opened_at'])
            resolved=dt(ticket['resolved_at']) if ticket.get('resolved_at') else None
            if resolved and resolved<opened:raise ValueError('Resolution before opening')
        except (KeyError,ValueError,TypeError):
            counts['unavailable']+=1;continue
        daily[opened.date().isoformat()]+=1
        due=opened+timedelta(minutes=10)
        if resolved:
            counts['resolved']+=1
            counts['met' if resolved<=due else 'breached']+=1
            durations.append((resolved-opened).total_seconds()/60)
        else:
            counts['open']+=1
            counts['overdue' if dt(NOW)>due else 'within_sla']+=1
    result={key:counts[key] for key in ['total','resolved','open','met','breached','overdue','within_sla','unavailable']}
    result.update(sla_minutes=10,met_percent=round(100*counts['met']/counts['resolved'],1) if counts['resolved'] else None,average_resolution_minutes=round(mean(durations),1) if durations else None,daily=[{'date':day,'tickets':count} for day,count in sorted(daily.items())],reference_time=NOW)
    return result
