from collections import Counter
from datetime import timedelta
from sqlalchemy.orm import Session
from sqlalchemy import select
from app.models.entities import Event, Detection, DetectionRule, Incident, IncidentEvent, Notification

DEFAULT_RULES = [
 {"name":"Repeated failed authentication","description":"Multiple failed authentication attempts observed for the same account or source.","severity":"high","conditions":{"kind":"failed_auth","threshold":5}},
 {"name":"Brute-force login behavior","description":"A burst of failed login attempts suggests possible password guessing.","severity":"critical","conditions":{"kind":"brute_force","threshold":8}},
 {"name":"Unusual request volume","description":"Request volume is above the configured baseline threshold.","severity":"high","conditions":{"kind":"request_volume","threshold":500}},
 {"name":"Suspicious network activity","description":"An event references a commonly sensitive service port or suspicious event category.","severity":"medium","conditions":{"kind":"network_indicator","ports":[23,4444,5555,1337]}},
 {"name":"Unauthorized access indicator","description":"Event type or authentication result indicates an access-denied/unauthorized action.","severity":"high","conditions":{"kind":"unauthorized"}},
 {"name":"Malware-like behavior indicator","description":"Event text contains a malware-like indicator; this is not proof of malware.","severity":"high","conditions":{"kind":"malware_keyword","keywords":["malware","ransom","payload","command-and-control","c2 beacon"]}},
]
SEVERITY_POINTS={"low":12,"medium":25,"high":40,"critical":55}

def seed_rules(db):
    for item in DEFAULT_RULES:
        if not db.scalar(select(DetectionRule).where(DetectionRule.name==item["name"])):
            db.add(DetectionRule(**item, enabled=True))
    db.commit()

def score_severity(score):
    return "critical" if score>=80 else "high" if score>=60 else "medium" if score>=30 else "low"

def evaluate_event(db: Session, event: Event):
    rules=list(db.scalars(select(DetectionRule).where(DetectionRule.enabled==True)))
    matches=[]
    recent=[]
    if event.source_ip:
        recent=list(db.scalars(select(Event).where(Event.source_ip==event.source_ip, Event.id!=event.id, Event.timestamp>=event.timestamp-timedelta(minutes=10)).limit(100)))
    fail_count=sum(1 for e in recent+[event] if (e.auth_result or "").lower() in {"failed","failure","denied","false"} or "fail" in (e.event_type or "").lower())
    for rule in rules:
        c=rule.conditions or {}; kind=c.get("kind"); hit=False; evidence={}
        if kind in {"failed_auth","brute_force"}:
            if event.auth_result is None and "login" not in event.event_type.lower() and "auth" not in event.event_type.lower(): continue
            threshold=int(c.get("threshold",5)); hit=fail_count>=threshold
            evidence={"failed_attempts_10m":fail_count,"threshold":threshold,"source_ip":event.source_ip}
        elif kind=="request_volume":
            val=event.request_count or 0; hit=val>=int(c.get("threshold",500)); evidence={"request_count":val,"threshold":int(c.get("threshold",500))}
        elif kind=="network_indicator":
            port=event.destination_port; txt=(event.event_type+" "+str(event.raw)).lower()
            hit=(port in c.get("ports",[])) or any(k in txt for k in ["port scan","suspicious network"]); evidence={"destination_port":port,"configured_ports":c.get("ports",[])}
        elif kind=="unauthorized":
            txt=(event.event_type+" "+str(event.auth_result or "")+" "+str(event.raw)).lower()
            hit=any(x in txt for x in ["unauthorized","access denied","forbidden","privilege escalation","permission denied"]); evidence={"event_type":event.event_type,"auth_result":event.auth_result}
        elif kind=="malware_keyword":
            txt=(event.event_type+" "+str(event.raw)).lower(); hit=any(k in txt for k in c.get("keywords",[])); evidence={"matched_text_fields":[event.event_type]}
        if hit:
            matches.append((rule,evidence))
            db.add(Detection(event_id=event.id,method="rule",rule_name=rule.name,description=rule.description,severity=rule.severity,points=SEVERITY_POINTS.get(rule.severity,20),evidence=evidence))
            rule.detection_count += 1
    rule_points=min(65,sum(SEVERITY_POINTS.get(r.severity,20) for r,_ in matches))
    # A score is a transparent prioritization heuristic, not a probability.
    score=min(100,rule_points + (10 if len(recent)>=3 else 0))
    event.threat_score=float(score); event.severity=score_severity(score)
    if matches:
        correlate_incident(db,event,matches,score)
    return {"matches":[r.name for r,_ in matches],"rule_points":rule_points,"repeat_points":10 if len(recent)>=3 else 0,"score":score,"severity":event.severity}

def correlate_incident(db,event,matches,score):
    # Correlate only on the same source IP within 30 minutes; retain a visible reason.
    inc=None
    if event.source_ip:
        inc=db.scalar(select(Incident).where(Incident.source_ip==event.source_ip,Incident.status.in_(["open","investigating"]),Incident.last_seen>=event.timestamp-timedelta(minutes=30)).order_by(Incident.last_seen.desc()).limit(1))
    rule_names=[r.name for r,_ in matches]
    if inc:
        inc.last_seen=event.timestamp; inc.event_count+=1; inc.threat_score=max(inc.threat_score,score)
        inc.severity=score_severity(inc.threat_score)
        old_evidence=inc.evidence_summary or {}
        methods=set(old_evidence.get("detection_methods",[])); methods.add("rule" if matches else "ml")
        inc.evidence_summary={**old_evidence,"rule_names":sorted(set(old_evidence.get("rule_names",[])+rule_names)),"detection_methods":sorted(methods)}
        reason=f"Same source IP {event.source_ip} and within 30-minute correlation window"
    else:
        inc=Incident(title=f"{event.severity.title()} suspicious activity from {event.source_ip or 'unknown source'}",description="Incident created from rule-based security evidence. Validate the activity before taking response action.",severity=score_severity(score),threat_score=score,source_ip=event.source_ip,username=event.username,first_seen=event.timestamp,last_seen=event.timestamp,event_count=1,evidence_summary={"rule_names":rule_names,"detection_methods":["rule" if matches else "ml"],"score_breakdown":{"rule_points":min(65,sum(SEVERITY_POINTS.get(r.severity,20) for r,_ in matches)),"repeat_points":max(0,score-min(65,sum(SEVERITY_POINTS.get(r.severity,20) for r,_ in matches)))}})
        db.add(inc); db.flush(); reason="Initial event matched: "+", ".join(rule_names)
        db.add(Notification(title=f"{inc.severity.title()} incident created",message=inc.title,level=inc.severity))
    db.flush()
    if not db.scalar(select(IncidentEvent).where(IncidentEvent.incident_id==inc.id,IncidentEvent.event_id==event.id)):
        db.add(IncidentEvent(incident_id=inc.id,event_id=event.id,correlation_reason=reason))
