from contextlib import asynccontextmanager
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Literal
import csv, io, json, os, secrets, hashlib, time
import pandas as pd
from fastapi import FastAPI, Depends, HTTPException, UploadFile, File, Query, Body
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy import select, func, desc, or_
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from app.core.config import settings
from app.core.database import Base, engine, get_db, SessionLocal
from app.core.security import hash_password, verify_password, create_access_token, get_current_user, require_roles
from app.models.entities import User, Event, Detection, Incident, IncidentEvent, IncidentNote, DetectionRule, Dataset, ModelRun, Notification, AuditLog, ReportRecord, AppSetting
from app.detection.rules import seed_rules, evaluate_event, score_severity
from app.ml.trainer import train_isolation_forest, score_with_pipeline
from app.ml.adapters import choose_adapter
from app.ml.evaluation import compare_detectors
from app.services.local_ai import (
    LocalModelInvalidResponse,
    LocalModelUnavailable,
    generate_local_chat_reply,
    generate_incident_summary,
)

Path(settings.upload_dir).mkdir(parents=True,exist_ok=True); Path(settings.model_dir).mkdir(parents=True,exist_ok=True); Path(settings.report_dir).mkdir(parents=True,exist_ok=True)
@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db: seed_rules(db)
    yield
app=FastAPI(title=settings.app_name,version="1.0.0",description="Centralized, AI-assisted monitoring for selected security events.",lifespan=lifespan)
app.add_middleware(CORSMiddleware,allow_origins=settings.cors_origin_list,allow_credentials=True,allow_methods=["*"],allow_headers=["*"])

class LoginIn(BaseModel): username:str; password:str
class UserCreate(BaseModel): username:str=Field(min_length=3,max_length=80); email:str; password:str=Field(min_length=10); role:str="viewer"
class EventIn(BaseModel):
    timestamp:datetime|None=None; source_ip:str|None=None; destination_ip:str|None=None; source_port:int|None=None; destination_port:int|None=None; protocol:str|None=None; event_type:str="unknown"; username:str|None=None; auth_result:str|None=None; request_count:int|None=None; bytes_sent:int|None=None; duration:float|None=None; raw:dict={}; source:str="api"; simulated:bool=False
class IncidentPatch(BaseModel): status:str|None=None; assigned_to:str|None=None; resolution_note:str|None=None
class NoteIn(BaseModel): note:str=Field(min_length=1,max_length=5000)
class ChatMessage(BaseModel): role:Literal["user","assistant"]; content:str=Field(min_length=1,max_length=1200)
class ChatIn(BaseModel): messages:list[ChatMessage]=Field(min_length=1,max_length=6)
class TrainIn(BaseModel): dataset_id:int; contamination:float=Field(default=0.05,gt=0.001,le=0.5); test_size:float=Field(default=0.2,ge=0.1,le=0.4); random_state:int=42
class CompareIn(BaseModel): dataset_id:int; contamination:float=Field(default=0.05,gt=0.001,le=0.5); test_size:float=Field(default=0.2,ge=0.1,le=0.4); random_state:int=42; repeats:int=Field(default=5,ge=2,le=10)
class SimIn(BaseModel): scenario:str="brute_force"; event_count:int=Field(default=20,ge=1,le=200); duration_minutes:int=Field(default=5,ge=1,le=1440)

def audit(db, actor, action, target_type=None, target_id=None, context=None):
    db.add(AuditLog(actor=actor,action=action,target_type=target_type,target_id=str(target_id) if target_id is not None else None,context=context or {}))
def event_dict(e):
    return {"id":e.id,"timestamp":e.timestamp.isoformat() if e.timestamp else None,"source_ip":e.source_ip,"destination_ip":e.destination_ip,"source_port":e.source_port,"destination_port":e.destination_port,"protocol":e.protocol,"event_type":e.event_type,"username":e.username,"auth_result":e.auth_result,"request_count":e.request_count,"bytes_sent":e.bytes_sent,"duration":e.duration,"source":e.source,"simulated":e.simulated,"severity":e.severity,"threat_score":e.threat_score,"raw":e.raw or {}}

def response_guidance(event_type, rule_names):
    text=(event_type or "").lower()+" "+" ".join(rule_names).lower()
    if "brute" in text or "failed authentication" in text: return "Validate the account owner, review authentication history, enforce MFA, and consider a temporary lockout after confirmation."
    if "unauthorized" in text or "privilege" in text: return "Verify the user's authorization, review recent permission changes, and preserve access logs for investigation."
    if "malware" in text: return "Isolate the affected endpoint if confirmed, preserve evidence, and run approved endpoint investigation procedures."
    if "request volume" in text or "network" in text: return "Validate whether the traffic is expected, inspect the destination service, and apply rate limiting or blocking only after review."
    return "Validate the source and affected account with the system owner, review related evidence, and record the investigation outcome."

def incident_dict(i):
    return {"id":i.id,"title":i.title,"description":i.description,"severity":i.severity,"threat_score":i.threat_score,"status":i.status,"assigned_to":i.assigned_to,"source_ip":i.source_ip,"username":i.username,"first_seen":i.first_seen.isoformat() if i.first_seen else None,"last_seen":i.last_seen.isoformat() if i.last_seen else None,"event_count":i.event_count,"evidence_summary":i.evidence_summary or {},"recommended_response":i.recommended_response,"created_at":i.created_at.isoformat() if i.created_at else None}
def process_event(db, data:dict, actor="system", dataset_id=None):
    ts=data.get("timestamp") or datetime.now(timezone.utc)
    if isinstance(ts,str):
        try: ts=datetime.fromisoformat(ts.replace("Z","+00:00"))
        except ValueError: ts=datetime.now(timezone.utc)
    if ts.tzinfo is None: ts=ts.replace(tzinfo=timezone.utc)
    key=hashlib.sha256(json.dumps({k:str(v) for k,v in data.items() if k not in {"raw"}},sort_keys=True).encode()).hexdigest()
    existing=db.scalar(select(Event).where(Event.event_key==key))
    if existing: return existing, {"duplicate":True,"matches":[]}
    allowed={"timestamp","source_ip","destination_ip","source_port","destination_port","protocol","event_type","username","auth_result","request_count","bytes_sent","duration","source","simulated","raw"}
    payload={k:v for k,v in data.items() if k in allowed}
    payload.update({"timestamp":ts,"event_key":key,"dataset_id":dataset_id,"source":payload.get("source", "api"),"simulated":bool(payload.get("simulated",False))})
    e=Event(**payload); db.add(e); db.flush()
    result=evaluate_event(db,e)
    active=db.scalar(select(ModelRun).where(ModelRun.is_active==True,ModelRun.status=="active").limit(1))
    ml_info=None
    if active and os.path.exists(active.artifact_path):
        try:
            raw=dict(e.raw or {}); raw.update({"source_port":e.source_port,"destination_port":e.destination_port,"request_count":e.request_count,"bytes_sent":e.bytes_sent,"duration":e.duration,"protocol":e.protocol,"event_type":e.event_type,"auth_result":e.auth_result})
            aliases={"dur":e.duration,"proto":e.protocol,"sbytes":e.bytes_sent,"dbytes":(e.raw or {}).get("dbytes"),"spkts":e.request_count,"dpkts":(e.raw or {}).get("dpkts"),"sport":e.source_port,"dsport":e.destination_port,"dst_port":e.destination_port,"src_port":e.source_port,"src_bytes":e.bytes_sent,"dst_bytes":(e.raw or {}).get("dst_bytes"),"protocol_type":e.protocol,"flag":(e.raw or {}).get("flag"),"service":(e.raw or {}).get("service"),"state":(e.raw or {}).get("state")}
            for key,value in aliases.items(): raw.setdefault(key,value)
            coverage=sum(1 for feature in active.features if feature in raw and raw[feature] is not None)/max(len(active.features),1)
            if coverage < 0.5: raise ValueError("Insufficient compatible feature coverage for the active model")
            raw={feature:raw.get(feature) for feature in active.features}
            scored=score_with_pipeline(active.artifact_path,raw); ml_info={**scored,"model_version":active.version}
            db.add(Detection(event_id=e.id,method="ml",description="Isolation Forest identified an observation as anomalous." if scored["is_anomaly"] else "Isolation Forest scored the observation as within the learned baseline.",severity="high" if scored["is_anomaly"] else "low",points=25 if scored["is_anomaly"] else 0,model_version=active.version,anomaly_score=scored["anomaly_score"],threshold=scored["threshold"],evidence={"is_anomaly":scored["is_anomaly"],"features_used":active.features}))
            if scored["is_anomaly"]:
                e.threat_score=min(100,e.threat_score+25); e.severity=score_severity(e.threat_score)
                if not result.get("matches"):
                    from app.detection.rules import correlate_incident
                    correlate_incident(db,e,[],e.threat_score)
                else:
                    links=list(db.scalars(select(IncidentEvent).where(IncidentEvent.event_id==e.id)))
                    for link in links:
                        inc=db.get(Incident,link.incident_id)
                        if inc:
                            inc.threat_score=max(inc.threat_score,e.threat_score); inc.severity=score_severity(inc.threat_score)
                            evidence=inc.evidence_summary or {}; methods=set(evidence.get("detection_methods",[])); methods.add("ml"); evidence["detection_methods"]=sorted(methods); inc.evidence_summary=evidence
        except Exception as ex:
            ml_info={"available":False,"reason":"Active model could not score this event; rule detection remains available."}
    links=list(db.scalars(select(IncidentEvent).where(IncidentEvent.event_id==e.id)))
    for link in links:
        incident=db.get(Incident,link.incident_id)
        if incident:
            incident.recommended_response=response_guidance(e.event_type,result.get("matches",[]))
    result["score_breakdown"]={"rule_points":result.get("rule_points",0),"repeat_points":result.get("repeat_points",0),"ml_points":25 if ml_info and ml_info.get("is_anomaly") else 0,"final_score":e.threat_score}
    result["ml"]=ml_info; result["score"]=e.threat_score; result["severity"]=e.severity
    db.flush()
    return e,result

@app.get("/api/health")
def health(): return {"status":"ok","application":settings.app_name,"environment":settings.environment}
@app.post("/api/auth/login")
def login(payload:LoginIn,db:Session=Depends(get_db)):
    user=db.scalar(select(User).where(User.username==payload.username))
    if not user or not user.is_active or not verify_password(payload.password,user.password_hash):
        audit(db,payload.username,"login.failure",context={"reason":"invalid_credentials"}); db.commit()
        raise HTTPException(401,"Invalid username or password")
    audit(db,user.username,"login.success",target_type="user",target_id=user.id); db.commit()
    return {"access_token":create_access_token(user),"token_type":"bearer","user":{"id":user.id,"username":user.username,"email":user.email,"role":user.role}}
@app.post("/api/auth/logout")
def logout(user:User=Depends(get_current_user),db:Session=Depends(get_db)):
    audit(db,user.username,"logout",target_type="user",target_id=user.id); db.commit(); return {"message":"Logged out. Discard the access token on the client."}
@app.get("/api/auth/me")
def me(user:User=Depends(get_current_user)): return {"id":user.id,"username":user.username,"email":user.email,"role":user.role}
@app.post("/api/users",status_code=201)
def create_user(payload:UserCreate,db:Session=Depends(get_db),user:User=Depends(require_roles("admin"))):
    if payload.role not in {"admin","analyst","viewer"}: raise HTTPException(422,"Invalid role")
    if db.scalar(select(User).where(or_(User.username==payload.username,User.email==payload.email))): raise HTTPException(409,"Username or email already exists")
    u=User(username=payload.username,email=payload.email,password_hash=hash_password(payload.password),role=payload.role); db.add(u); audit(db,user.username,"user.create","user",payload.username); db.commit(); db.refresh(u)
    return {"id":u.id,"username":u.username,"email":u.email,"role":u.role,"is_active":u.is_active}
@app.get("/api/users")
def users(db:Session=Depends(get_db),user:User=Depends(require_roles("admin"))): return [{"id":u.id,"username":u.username,"email":u.email,"role":u.role,"is_active":u.is_active} for u in db.scalars(select(User).order_by(User.id))]

@app.get("/api/dashboard/summary")
def dashboard_summary(db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    total=db.scalar(select(func.count(Event.id))) or 0; suspicious=db.scalar(select(func.count(Event.id)).where(Event.threat_score>=30)) or 0
    open_inc=db.scalar(select(func.count(Incident.id)).where(Incident.status.in_(["open","investigating"]))) or 0
    critical=db.scalar(select(func.count(Incident.id)).where(Incident.severity=="critical",Incident.status.in_(["open","investigating"]))) or 0
    high=db.scalar(select(func.count(Incident.id)).where(Incident.severity=="high",Incident.status.in_(["open","investigating"]))) or 0
    avg=db.scalar(select(func.avg(Event.threat_score))) or 0
    return {"total_events":total,"suspicious_events":suspicious,"open_incidents":open_inc,"critical_incidents":critical,"high_incidents":high,"rule_detections":db.scalar(select(func.count(Detection.id)).where(Detection.method=="rule")) or 0,"ml_detections":db.scalar(select(func.count(Detection.id)).where(Detection.method=="ml",Detection.points>0)) or 0,"average_threat_score":round(float(avg),2),"resolved_incidents":db.scalar(select(func.count(Incident.id)).where(Incident.status=="resolved")) or 0}
@app.get("/api/dashboard/trends")
def dashboard_trends(days:int=Query(7,ge=1,le=90),db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    cutoff=datetime.now(timezone.utc)-timedelta(days=days); events=list(db.scalars(select(Event).where(Event.timestamp>=cutoff)))
    buckets={}
    for e in events:
        day=e.timestamp.date().isoformat(); b=buckets.setdefault(day,{"date":day,"total":0,"suspicious":0,"rule":0,"ml":0}); b["total"]+=1; b["suspicious"]+=int(e.threat_score>=30)
    for d in db.scalars(select(Detection).where(Detection.created_at>=cutoff)):
        day=d.created_at.date().isoformat(); b=buckets.setdefault(day,{"date":day,"total":0,"suspicious":0,"rule":0,"ml":0}); b[d.method]+=1
    return sorted(buckets.values(),key=lambda x:x["date"])
@app.get("/api/dashboard/severity-distribution")
def severity_distribution(db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    rows=db.execute(select(Event.severity,func.count(Event.id)).group_by(Event.severity)).all(); return [{"severity":k,"count":v} for k,v in rows]
@app.get("/api/dashboard/top-sources")
def top_sources(db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    rows=db.execute(select(Event.source_ip,func.count(Event.id).label("count")).where(Event.source_ip.is_not(None)).group_by(Event.source_ip).order_by(desc("count")).limit(8)).all(); return [{"source_ip":ip,"count":n} for ip,n in rows]

@app.post("/api/events/ingest",status_code=201)
def ingest(payload:EventIn,db:Session=Depends(get_db),user:User=Depends(require_roles("admin","analyst"))):
    e,result=process_event(db,payload.model_dump(),user.username); audit(db,user.username,"event.ingest","event",e.id); db.commit(); db.refresh(e); return {"event":event_dict(e),"detection":result}
@app.post("/api/events/upload")
async def upload_events(file:UploadFile=File(...),db:Session=Depends(get_db),user:User=Depends(require_roles("admin","analyst"))):
    name=Path(file.filename or "upload").name
    if Path(name).suffix.lower() not in {".csv",".json"}: raise HTTPException(415,"Only CSV and JSON files are supported")
    data=await file.read(settings.max_upload_mb*1024*1024+1)
    if len(data)>settings.max_upload_mb*1024*1024: raise HTTPException(413,"File exceeds configured upload limit")
    try:
        if name.lower().endswith(".csv"):
            frame=pd.read_csv(io.BytesIO(data),low_memory=False)
            records=frame.astype(object).where(pd.notna(frame),None).to_dict(orient="records")
        else:
            obj=json.loads(data)
            records=obj if isinstance(obj,list) else obj.get("events",[]) if isinstance(obj,dict) else None
            if not isinstance(records,list): raise ValueError("JSON must be an array of event objects or an object with an events array")
    except Exception as ex: raise HTTPException(422,f"Could not parse upload: {str(ex)[:200]}")
    if len(records)>10000: raise HTTPException(413,"A maximum of 10,000 events can be ingested per request")
    good=0; errors=[]
    for idx,rec in enumerate(records,1):
        if not isinstance(rec,dict): errors.append({"row":idx,"error":"Record must be an object"}); continue
        try:
            # preserve original fields in raw while mapping common column names
            norm={"timestamp":rec.get("timestamp") or rec.get("time"),"source_ip":rec.get("source_ip") or rec.get("srcip") or rec.get("src_ip"),"destination_ip":rec.get("destination_ip") or rec.get("dstip") or rec.get("dst_ip"),"source_port":rec.get("source_port") or rec.get("sport"),"destination_port":rec.get("destination_port") or rec.get("dsport"),"protocol":rec.get("protocol") or rec.get("proto"),"event_type":rec.get("event_type") or rec.get("type") or rec.get("attack_cat") or "imported_event","username":rec.get("username") or rec.get("user"),"auth_result":rec.get("auth_result") or rec.get("login_result"),"request_count":rec.get("request_count"),"bytes_sent":rec.get("bytes_sent") or rec.get("sbytes"),"duration":rec.get("duration") or rec.get("dur"),"raw":rec,"source":"upload","simulated":str(rec.get("source","")).upper()=="SIMULATED"}
            for k in ["source_port","destination_port","request_count","bytes_sent"]:
                if norm[k] is not None: norm[k]=int(float(norm[k]))
            if norm["duration"] is not None: norm["duration"]=float(norm["duration"])
            process_event(db,norm,user.username); good+=1
        except Exception as ex: errors.append({"row":idx,"error":str(ex)[:180]})
    audit(db,user.username,"events.upload","event_batch",context={"filename":name,"accepted":good,"failed":len(errors)}); db.commit()
    return {"filename":name,"total_rows":len(records),"successful_rows":good,"failed_rows":len(errors),"errors":errors[:100]}
@app.get("/api/events")
def list_events(page:int=Query(1,ge=1),page_size:int=Query(25,ge=1,le=100),search:str|None=None,severity:str|None=None,source_ip:str|None=None,event_type:str|None=None,method:str|None=None,suspicious_only:bool=False,db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    q=select(Event)
    if search: q=q.where(or_(Event.source_ip.contains(search),Event.destination_ip.contains(search),Event.username.contains(search),Event.event_type.contains(search)))
    if severity: q=q.where(Event.severity==severity.lower())
    if source_ip: q=q.where(Event.source_ip.contains(source_ip))
    if event_type: q=q.where(Event.event_type.contains(event_type))
    if suspicious_only: q=q.where(Event.threat_score>=30)
    if method in {"rule","ml"}: q=q.where(Event.id.in_(select(Detection.event_id).where(Detection.method==method)))
    total=db.scalar(select(func.count()).select_from(q.subquery())) or 0
    rows=list(db.scalars(q.order_by(Event.timestamp.desc()).offset((page-1)*page_size).limit(page_size)))
    return {"items":[event_dict(e) for e in rows],"total":total,"page":page,"page_size":page_size,"pages":(total+page_size-1)//page_size}
@app.get("/api/events/{event_id}")
def event_detail(event_id:int,db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    e=db.get(Event,event_id)
    if not e: raise HTTPException(404,"Event not found")
    detections=list(db.scalars(select(Detection).where(Detection.event_id==event_id)))
    rel=list(db.scalars(select(IncidentEvent).where(IncidentEvent.event_id==event_id)))
    rule_points=sum(d.points for d in detections if d.method=="rule")
    ml_points=sum(d.points for d in detections if d.method=="ml")
    return {"event":event_dict(e),"detections":[{"id":d.id,"method":d.method,"rule_name":d.rule_name,"description":d.description,"severity":d.severity,"points":d.points,"model_version":d.model_version,"anomaly_score":d.anomaly_score,"threshold":d.threshold,"evidence":d.evidence} for d in detections],"incidents":[x.incident_id for x in rel],"explanation":{"rule_points":rule_points,"ml_points":ml_points,"repeat_points":max(0,e.threat_score-min(100,rule_points+ml_points)),"final_score":e.threat_score,"severity":e.severity,"summary":"The final score combines stored rule evidence, repeated activity, and compatible ML anomaly evidence."}}

@app.get("/api/incidents")
def list_incidents(status:str|None=None,severity:str|None=None,page:int=Query(1,ge=1),page_size:int=Query(25,ge=1,le=100),db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    q=select(Incident)
    if status:q=q.where(Incident.status==status.lower())
    if severity:q=q.where(Incident.severity==severity.lower())
    total=db.scalar(select(func.count()).select_from(q.subquery())) or 0
    items=list(db.scalars(q.order_by(Incident.updated_at.desc()).offset((page-1)*page_size).limit(page_size)))
    return {"items":[incident_dict(i) for i in items],"total":total,"page":page,"page_size":page_size}
@app.get("/api/incidents/{incident_id}")
def incident_detail(incident_id:int,db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    i=db.get(Incident,incident_id)
    if not i: raise HTTPException(404,"Incident not found")
    links=list(db.scalars(select(IncidentEvent).where(IncidentEvent.incident_id==i.id)))
    events=[event_dict(e) for link in links if (e:=db.get(Event,link.event_id))]
    notes=list(db.scalars(select(IncidentNote).where(IncidentNote.incident_id==i.id).order_by(IncidentNote.created_at.desc())))
    return {"incident":incident_dict(i),"related_events":[{"event":e,"correlation_reason":links[n].correlation_reason} for n,e in enumerate(events)],"notes":[{"author":n.author,"note":n.note,"created_at":n.created_at.isoformat()} for n in notes]}
@app.patch("/api/incidents/{incident_id}")
def update_incident(incident_id:int,payload:IncidentPatch,db:Session=Depends(get_db),user:User=Depends(require_roles("admin","analyst"))):
    i=db.get(Incident,incident_id)
    if not i: raise HTTPException(404,"Incident not found")
    data=payload.model_dump(exclude_unset=True)
    if "status" in data and data["status"] not in {"open","investigating","resolved","false_positive"}: raise HTTPException(422,"Invalid incident status")
    note=data.pop("resolution_note",None)
    for k,v in data.items(): setattr(i,k,v)
    if note: db.add(IncidentNote(incident_id=i.id,author=user.username,note=note))
    audit(db,user.username,"incident.update","incident",i.id,context={"fields":list(data.keys())}); db.commit(); db.refresh(i); return incident_dict(i)
@app.post("/api/incidents/{incident_id}/notes",status_code=201)
def add_note(incident_id:int,payload:NoteIn,db:Session=Depends(get_db),user:User=Depends(require_roles("admin","analyst"))):
    if not db.get(Incident,incident_id): raise HTTPException(404,"Incident not found")
    n=IncidentNote(incident_id=incident_id,author=user.username,note=payload.note); db.add(n); audit(db,user.username,"incident.note","incident",incident_id); db.commit(); return {"id":n.id,"author":n.author,"note":n.note,"created_at":n.created_at.isoformat()}
@app.get("/api/incidents/{incident_id}/summary")
def incident_summary(incident_id:int,db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    i=db.get(Incident,incident_id)
    if not i: raise HTTPException(404,"Incident not found")
    evs=list(db.scalars(select(Event).join(IncidentEvent,IncidentEvent.event_id==Event.id).where(IncidentEvent.incident_id==i.id)))
    rules=(i.evidence_summary or {}).get("rule_names",[])
    summary={"what_happened":i.description,"why_flagged":"Matched rules: "+(", ".join(rules) if rules else "stored detection evidence"),"evidence":{"event_count":i.event_count,"source_ip":i.source_ip,"username":i.username,"first_seen":i.first_seen.isoformat(),"last_seen":i.last_seen.isoformat()},"severity":i.severity,"threat_score":i.threat_score,"score_breakdown":(i.evidence_summary or {}).get("score_breakdown",{}),"recommended_steps":["Validate the source and affected account with the system owner.","Review related event timestamps and matching rule evidence.","If activity is confirmed malicious, follow the organization's approved containment process.","Record the investigation outcome and resolution notes."],"limitations":"This summary uses stored platform evidence only. It does not establish attacker identity, external IP reputation, or confirmed compromise."}
    return summary

@app.post("/api/incidents/{incident_id}/ai-summary")
async def incident_ai_summary(incident_id:int,db:Session=Depends(get_db),user:User=Depends(require_roles("admin","analyst"))):
    incident=db.get(Incident,incident_id)
    if not incident: raise HTTPException(404,"Incident not found")
    events=list(db.scalars(select(Event).join(IncidentEvent,IncidentEvent.event_id==Event.id).where(IncidentEvent.incident_id==incident.id).order_by(Event.timestamp.desc()).limit(25)))
    events.reverse()
    event_context=[{"event_id":event.id,"timestamp":event.timestamp.isoformat() if event.timestamp else None,"source_ip":event.source_ip,"destination_ip":event.destination_ip,"event_type":event.event_type,"protocol":event.protocol,"auth_result":event.auth_result,"request_count":event.request_count,"threat_score":event.threat_score,"severity":event.severity} for event in events]
    incident_context={"incident_id":incident.id,"title":incident.title,"description":incident.description,"severity":incident.severity,"threat_score":incident.threat_score,"status":incident.status,"event_count":incident.event_count,"events_included":len(event_context),"source_ip":incident.source_ip,"username":incident.username,"first_seen":incident.first_seen.isoformat() if incident.first_seen else None,"last_seen":incident.last_seen.isoformat() if incident.last_seen else None,"evidence_summary":incident.evidence_summary or {}}
    try:
        summary=await generate_incident_summary(incident_context,event_context)
    except LocalModelUnavailable as ex:
        raise HTTPException(503,str(ex)) from ex
    except LocalModelInvalidResponse as ex:
        raise HTTPException(502,str(ex)) from ex
    audit(db,user.username,"incident.ai_summary","incident",incident.id,context={"provider":"ollama","model":settings.ollama_model,"events_included":len(event_context)})
    db.commit()
    return {**summary,"provider":"ollama","model":settings.ollama_model,"events_included":len(event_context)}

@app.post("/api/ai/chat")
async def local_ai_chat(payload:ChatIn,user:User=Depends(get_current_user)):
    if payload.messages[-1].role!="user" or not payload.messages[-1].content.strip():
        raise HTTPException(422,"The final chat message must contain a user question")
    try:
        return await generate_local_chat_reply([message.model_dump() for message in payload.messages])
    except LocalModelUnavailable as ex:
        raise HTTPException(503,str(ex)) from ex
    except LocalModelInvalidResponse as ex:
        raise HTTPException(502,str(ex)) from ex

@app.get("/api/rules")
def rules(db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    return [{"id":r.id,"name":r.name,"description":r.description,"enabled":r.enabled,"severity":r.severity,"conditions":r.conditions,"detection_count":r.detection_count} for r in db.scalars(select(DetectionRule).order_by(DetectionRule.id))]
@app.patch("/api/rules/{rule_id}")
def update_rule(rule_id:int,payload:dict=Body(...),db:Session=Depends(get_db),user:User=Depends(require_roles("admin"))):
    r=db.get(DetectionRule,rule_id)
    if not r: raise HTTPException(404,"Rule not found")
    if "enabled" in payload: r.enabled=bool(payload["enabled"])
    if "severity" in payload:
        if payload["severity"] not in {"low","medium","high","critical"}: raise HTTPException(422,"Invalid severity")
        r.severity=payload["severity"]
    audit(db,user.username,"rule.update","rule",r.id,context={"fields":list(payload.keys())}); db.commit(); return {"id":r.id,"name":r.name,"enabled":r.enabled,"severity":r.severity}

@app.post("/api/datasets/upload",status_code=201)
async def upload_dataset(name:str|None=None,description:str="",file:UploadFile=File(...),db:Session=Depends(get_db),user:User=Depends(require_roles("admin","analyst"))):
    filename=Path(file.filename or "dataset").name
    if Path(filename).suffix.lower() not in {".csv",".json"}: raise HTTPException(415,"Upload a CSV or JSON dataset")
    raw=await file.read(settings.max_upload_mb*1024*1024+1)
    if len(raw)>settings.max_upload_mb*1024*1024: raise HTTPException(413,"Dataset exceeds configured upload limit")
    safe_name=secrets.token_hex(12)+Path(filename).suffix.lower(); dest=os.path.abspath(os.path.join(settings.upload_dir,safe_name))
    try:
        with open(dest,"wb") as f:f.write(raw)
        df=pd.read_csv(dest,low_memory=False) if filename.lower().endswith(".csv") else pd.read_json(dest)
        if df.empty or len(df.columns)<2: raise ValueError("Dataset must contain rows and at least two columns")
        if len(df)>500000: raise ValueError("Dataset exceeds 500,000 row safety limit")
        adapter=choose_adapter(df)
        label=adapter.label_column(df)
        profile={"columns":[{"name":str(c),"dtype":str(df[c].dtype),"missing":int(df[c].isna().sum()),"unique":int(df[c].nunique(dropna=True)),"sample":df[c].dropna().astype(str).head(3).tolist()} for c in df.columns],"duplicate_rows":int(df.duplicated().sum()),"label_column":label,"label_distribution":df[label].astype(str).value_counts().head(30).to_dict() if label else {},"numeric_summary":json.loads(df.select_dtypes(include="number").describe().to_json()),"warnings":(["No recognized label column; supervised evaluation metrics will be unavailable."] if not label else [])}
    except Exception as ex:
        if os.path.exists(dest): os.remove(dest)
        raise HTTPException(422,"Dataset validation failed: "+str(ex)[:250])
    d=Dataset(name=(name or filename)[:200],description=description,source_type="upload",adapter=adapter.name,file_path=dest,file_size=len(raw),row_count=len(df),column_count=len(df.columns),status="ready_for_training",profile=profile,created_by=user.username)
    db.add(d); db.flush(); audit(db,user.username,"dataset.upload","dataset",d.id,context={"filename":filename,"rows":len(df),"adapter":adapter.name}); db.commit(); db.refresh(d)
    return {"id":d.id,"name":d.name,"adapter":d.adapter,"file_size":d.file_size,"row_count":d.row_count,"column_count":d.column_count,"status":d.status,"profile":d.profile,"created_at":d.created_at.isoformat()}
@app.get("/api/datasets")
def datasets(db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    return [{"id":d.id,"name":d.name,"adapter":d.adapter,"source_type":d.source_type,"file_size":d.file_size,"row_count":d.row_count,"column_count":d.column_count,"status":d.status,"created_at":d.created_at.isoformat()} for d in db.scalars(select(Dataset).order_by(Dataset.created_at.desc()))]
@app.get("/api/datasets/{dataset_id}")
def dataset_detail(dataset_id:int,db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    d=db.get(Dataset,dataset_id)
    if not d: raise HTTPException(404,"Dataset not found")
    return {"id":d.id,"name":d.name,"description":d.description,"adapter":d.adapter,"file_size":d.file_size,"row_count":d.row_count,"column_count":d.column_count,"status":d.status,"profile":d.profile,"created_at":d.created_at.isoformat()}
@app.delete("/api/datasets/{dataset_id}")
def delete_dataset(dataset_id:int,db:Session=Depends(get_db),user:User=Depends(require_roles("admin"))):
    d=db.get(Dataset,dataset_id)
    if not d: raise HTTPException(404,"Dataset not found")
    if db.scalar(select(ModelRun).where(ModelRun.dataset_id==d.id,ModelRun.is_active==True)): raise HTTPException(409,"Cannot delete a dataset used by the active model")
    path=d.file_path; db.delete(d); audit(db,user.username,"dataset.delete","dataset",dataset_id); db.commit()
    if path and os.path.exists(path): os.remove(path)
    return {"deleted":True}

@app.post("/api/ml/train",status_code=201)
def train(payload:TrainIn,db:Session=Depends(get_db),user:User=Depends(require_roles("admin","analyst"))):
    d=db.get(Dataset,payload.dataset_id)
    if not d or not d.file_path or not os.path.exists(d.file_path): raise HTTPException(404,"Dataset or stored dataset file not found")
    try: result=train_isolation_forest(d.file_path,d.id,payload.contamination,payload.test_size,payload.random_state)
    except Exception as ex: raise HTTPException(422,"Training failed: "+str(ex)[:300])
    run=ModelRun(name=f"Isolation Forest — {d.name}",version=result["version"],algorithm="IsolationForest",dataset_id=d.id,artifact_path=result["artifact_path"],status="trained",training_rows=result["training_rows"],features=result["features"],parameters=result["parameters"],metrics=result["metrics"],duration_seconds=result["duration_seconds"])
    db.add(run); audit(db,user.username,"model.train","model",result["version"],context={"dataset_id":d.id,"rows":result["training_rows"]}); db.commit(); db.refresh(run)
    return {"id":run.id,"version":run.version,"algorithm":run.algorithm,"dataset_id":run.dataset_id,"training_rows":run.training_rows,"features":run.features,"parameters":run.parameters,"metrics":run.metrics,"duration_seconds":run.duration_seconds,"status":run.status,"adapter":result["adapter"]}
@app.post("/api/ml/compare")
def compare_models(payload:CompareIn,db:Session=Depends(get_db),user:User=Depends(require_roles("admin","analyst"))):
    d=db.get(Dataset,payload.dataset_id)
    if not d or not d.file_path or not os.path.exists(d.file_path): raise HTTPException(404,"Dataset or stored dataset file not found")
    try: result=compare_detectors(d.file_path,payload.test_size,payload.contamination,payload.random_state,payload.repeats)
    except Exception as ex: raise HTTPException(422,"Comparison failed: "+str(ex)[:300])
    audit(db,user.username,"model.compare","dataset",d.id,context={"methods":["rule_only","ml_only","hybrid"],"test_rows":result["evaluation"]["test_rows"],"repeats":result["evaluation"]["repeats"]}); db.commit()
    return result
@app.get("/api/ml/runs")
def model_runs(db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    return [{"id":m.id,"name":m.name,"version":m.version,"algorithm":m.algorithm,"dataset_id":m.dataset_id,"training_rows":m.training_rows,"features":m.features,"parameters":m.parameters,"metrics":m.metrics,"duration_seconds":m.duration_seconds,"status":m.status,"is_active":m.is_active,"created_at":m.created_at.isoformat()} for m in db.scalars(select(ModelRun).order_by(ModelRun.created_at.desc()))]
@app.post("/api/ml/models/{model_id}/activate")
def activate_model(model_id:int,db:Session=Depends(get_db),user:User=Depends(require_roles("admin","analyst"))):
    m=db.get(ModelRun,model_id)
    if not m: raise HTTPException(404,"Model run not found")
    if not os.path.isfile(m.artifact_path): raise HTTPException(409,"Model artifact is missing; activation refused")
    # Single transaction deactivates the old model and activates this verified artifact.
    db.query(ModelRun).filter(ModelRun.is_active==True).update({ModelRun.is_active:False,ModelRun.status:"trained"},synchronize_session=False)
    db.flush()
    m.is_active=True; m.status="active"; audit(db,user.username,"model.activate","model",m.version); db.commit()
    return {"id":m.id,"version":m.version,"is_active":True,"status":"active"}
@app.get("/api/ml/models/active")
def active_model(db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    m=db.scalar(select(ModelRun).where(ModelRun.is_active==True).limit(1))
    return {"active":None if not m else {"id":m.id,"version":m.version,"algorithm":m.algorithm,"dataset_id":m.dataset_id,"features":m.features,"metrics":m.metrics}}

@app.post("/api/simulator/run")
def simulate(payload:SimIn,db:Session=Depends(get_db),user:User=Depends(require_roles("admin","analyst"))):
    now=datetime.now(timezone.utc); out=[]
    scenarios={"brute_force":("failed_login","failed","user_admin",23),"repeated_failed_auth":("login_failure","failed","user_demo",22),"suspicious_access":("unauthorized_access","denied","user_demo",443),"abnormal_user_behavior":("unusual_user_activity",None,"user_demo",443),"high_request_volume":("high_request_volume",None,"service_account",8080),"suspicious_network":("suspicious_network_activity",None,"user_demo",4444),"malware_like":("malware_like_indicator",None,"endpoint-07",445),"privilege_escalation":("privilege_escalation_indicator","denied","user_demo",22)}
    if payload.scenario not in scenarios: raise HTTPException(422,"Unsupported scenario")
    typ,auth,usern,port=scenarios[payload.scenario]
    for idx in range(payload.event_count):
        dt=now-timedelta(minutes=payload.duration_minutes)+timedelta(seconds=(payload.duration_minutes*60*idx/max(payload.event_count,1)))
        raw={"scenario":payload.scenario,"simulation":"SIMULATED","sequence":idx+1}
        data={"timestamp":dt,"source_ip":"198.51.100.42","destination_ip":"192.0.2.10","source_port":40000+idx,"destination_port":port,"protocol":"TCP","event_type":typ,"username":usern,"auth_result":auth,"request_count":800 if payload.scenario=="high_request_volume" else 1,"bytes_sent":1024*(idx+1),"duration":0.1+idx/10,"raw":raw,"source":"SIMULATED","simulated":True}
        e,result=process_event(db,data,user.username); out.append({"event_id":e.id,"score":e.threat_score,"severity":e.severity,"rule_matches":result.get("matches",[]),"ml":result.get("ml")})
    audit(db,user.username,"simulation.run","simulation",payload.scenario,context={"count":payload.event_count}); db.commit()
    return {"scenario":payload.scenario,"generated":len(out),"simulated":True,"results":out,"incident_ids":list({link.incident_id for link in db.scalars(select(IncidentEvent).where(IncidentEvent.event_id.in_([x["event_id"] for x in out])))})}
@app.get("/api/simulator/scenarios")
def simulator_scenarios(user:User=Depends(get_current_user)):
    return ["brute_force","repeated_failed_auth","suspicious_access","abnormal_user_behavior","high_request_volume","suspicious_network","malware_like","privilege_escalation"]

@app.get("/api/notifications")
def notifications(db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    return [{"id":n.id,"title":n.title,"message":n.message,"level":n.level,"read":n.read,"created_at":n.created_at.isoformat()} for n in db.scalars(select(Notification).where(or_(Notification.user_id==None,Notification.user_id==user.id)).order_by(Notification.created_at.desc()).limit(100))]
@app.post("/api/notifications/{notification_id}/read")
def mark_notification(notification_id:int,db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    n=db.get(Notification,notification_id)
    if not n: raise HTTPException(404,"Notification not found")
    n.read=True; db.commit(); return {"id":n.id,"read":True}
@app.get("/api/audit-logs")
def audit_logs(page:int=Query(1,ge=1),page_size:int=Query(50,ge=1,le=100),db:Session=Depends(get_db),user:User=Depends(require_roles("admin"))):
    rows=list(db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).offset((page-1)*page_size).limit(page_size)))
    return [{"id":x.id,"actor":x.actor,"action":x.action,"target_type":x.target_type,"target_id":x.target_id,"context":x.context,"created_at":x.created_at.isoformat()} for x in rows]
@app.get("/api/search")
def global_search(q:str=Query(min_length=1,max_length=120),db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    like=f"%{q}%"; results=[]
    for e in db.scalars(select(Event).where(or_(Event.source_ip.like(like),Event.username.like(like),Event.event_type.like(like))).limit(8)): results.append({"type":"event","id":e.id,"title":e.event_type,"subtitle":e.source_ip or e.username or "Security event"})
    for i in db.scalars(select(Incident).where(or_(Incident.title.like(like),Incident.source_ip.like(like))).limit(8)): results.append({"type":"incident","id":i.id,"title":i.title,"subtitle":f"{i.severity} · {i.status}"})
    for r in db.scalars(select(DetectionRule).where(DetectionRule.name.like(like)).limit(5)): results.append({"type":"rule","id":r.id,"title":r.name,"subtitle":r.severity})
    for d in db.scalars(select(Dataset).where(Dataset.name.like(like)).limit(5)): results.append({"type":"dataset","id":d.id,"title":d.name,"subtitle":f"{d.row_count} records"})
    return {"query":q,"results":results[:25]}
@app.get("/api/analytics/overview")
def analytics_overview(db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    cats=db.execute(select(Event.event_type,func.count(Event.id)).group_by(Event.event_type).order_by(desc(func.count(Event.id))).limit(10)).all()
    methods=db.execute(select(Detection.method,func.count(Detection.id)).group_by(Detection.method)).all()
    scores=db.execute(select(Event.severity,func.count(Event.id)).group_by(Event.severity)).all()
    return {"event_categories":[{"category":x,"count":n} for x,n in cats],"detection_methods":[{"method":x,"count":n} for x,n in methods],"severity_distribution":[{"severity":x,"count":n} for x,n in scores],"simulated_events":db.scalar(select(func.count(Event.id)).where(Event.simulated==True)) or 0,"imported_events":db.scalar(select(func.count(Event.id)).where(Event.simulated==False)) or 0}
@app.get("/api/intelligence/indicators")
def indicators(db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    rows=db.execute(select(Event.source_ip,func.count(Event.id),func.min(Event.timestamp),func.max(Event.timestamp),func.max(Event.threat_score)).where(Event.source_ip.is_not(None)).group_by(Event.source_ip).having(func.max(Event.threat_score)>=30).order_by(desc(func.count(Event.id))).limit(100)).all()
    return [{"indicator":ip,"observations":n,"first_seen":first.isoformat(),"last_seen":last.isoformat(),"max_observed_score":score,"confidence":"observed internally" if n<5 else "repeated internal evidence","source":"local platform records; no external feed queried"} for ip,n,first,last,score in rows]

@app.post("/api/reports/generate",status_code=201)
def generate_report(payload:dict=Body(default={}),db:Session=Depends(get_db),user:User=Depends(require_roles("admin","analyst"))):
    kind=payload.get("type","security_summary")
    if kind not in {"security_summary","incident_report","event_export","model_evaluation"}: raise HTTPException(422,"Unsupported report type")
    if kind=="event_export":
        rows=list(db.scalars(select(Event).order_by(Event.timestamp.desc()).limit(50000))); path=os.path.join(settings.report_dir,f"events-{secrets.token_hex(8)}.csv")
        fields=["id","timestamp","source_ip","destination_ip","protocol","event_type","username","auth_result","severity","threat_score","source","simulated"]
        with open(path,"w",newline="",encoding="utf-8") as f:
            w=csv.DictWriter(f,fieldnames=fields);w.writeheader()
            for e in rows: w.writerow({k:getattr(e,k) for k in fields})
        title="Security event export"; ext="csv"
    else:
        path=os.path.join(settings.report_dir,f"report-{secrets.token_hex(8)}.pdf"); styles=getSampleStyleSheet(); story=[]
        story.append(Paragraph(settings.app_name,styles["Title"])); story.append(Paragraph(kind.replace("_"," ").title(),styles["Heading2"])); story.append(Paragraph("Generated: "+datetime.now(timezone.utc).isoformat(),styles["Normal"])); story.append(Spacer(1,12))
        total=db.scalar(select(func.count(Event.id))) or 0; sus=db.scalar(select(func.count(Event.id)).where(Event.threat_score>=30)) or 0; openi=db.scalar(select(func.count(Incident.id)).where(Incident.status.in_(["open","investigating"]))) or 0
        data=[["Metric","Value"],["Total events",str(total)],["Suspicious events (score ≥ 30)",str(sus)],["Open/investigating incidents",str(openi)]]
        t=Table(data,colWidths=[300,150]);t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#1e293b")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.5,colors.grey),("PADDING",(0,0),(-1,-1),7)]));story.append(t);story.append(Spacer(1,18))
        story.append(Paragraph("Recent incidents",styles["Heading2"]))
        for i in db.scalars(select(Incident).order_by(Incident.updated_at.desc()).limit(25)):
            story.append(Paragraph(f"#{i.id} · {i.severity.upper()} · score {i.threat_score:.0f} · {i.status}: {i.title}",styles["BodyText"]))
        story.append(Spacer(1,12));story.append(Paragraph("Limitations: anomaly and threat scores are prioritization signals, not calibrated attack probabilities. The report reflects records stored in this application and does not establish external attribution.",styles["Italic"]))
        SimpleDocTemplate(path,pagesize=A4).build(story); title=kind.replace("_"," ").title(); ext="pdf"
    rec=ReportRecord(title=title,report_type=kind,file_path=path,generated_by=user.username,parameters=payload);db.add(rec);audit(db,user.username,"report.generate","report",title);db.commit();db.refresh(rec)
    return {"id":rec.id,"title":rec.title,"report_type":rec.report_type,"filename":os.path.basename(path),"download_url":f"/api/reports/{rec.id}/download","created_at":rec.created_at.isoformat(),"format":ext}
@app.get("/api/reports")
def reports(db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    return [{"id":r.id,"title":r.title,"report_type":r.report_type,"generated_by":r.generated_by,"created_at":r.created_at.isoformat(),"download_url":f"/api/reports/{r.id}/download"} for r in db.scalars(select(ReportRecord).order_by(ReportRecord.created_at.desc()))]
@app.get("/api/reports/{report_id}/download")
def download_report(report_id:int,db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    r=db.get(ReportRecord,report_id)
    if not r or not os.path.isfile(r.file_path): raise HTTPException(404,"Report file not found")
    return FileResponse(r.file_path,filename=os.path.basename(r.file_path),media_type="text/csv" if r.file_path.endswith(".csv") else "application/pdf")

@app.get("/api/settings")
def get_settings_api(db:Session=Depends(get_db),user:User=Depends(require_roles("admin"))):
    return {"app_name":settings.app_name,"environment":settings.environment,"max_upload_mb":settings.max_upload_mb,"database":"SQLite" if settings.database_url.startswith("sqlite") else "PostgreSQL-compatible","demo_mode":settings.demo_mode,"settings":[{"key":s.key,"value":s.value} for s in db.scalars(select(AppSetting))]}
@app.patch("/api/settings/{key}")
def update_setting(key:str,payload:dict=Body(...),db:Session=Depends(get_db),user:User=Depends(require_roles("admin"))):
    allowed={"threat_score_thresholds","correlation_window_minutes","retention_days"}
    if key not in allowed: raise HTTPException(422,"Unsupported setting key")
    s=db.scalar(select(AppSetting).where(AppSetting.key==key))
    if not s:s=AppSetting(key=key,value=payload)
    else:s.value=payload
    db.add(s);audit(db,user.username,"settings.update","setting",key);db.commit();return {"key":key,"value":s.value}

@app.post("/api/admin/seed-demo")
def seed_demo(db:Session=Depends(get_db),user:User=Depends(require_roles("admin","analyst"))):
    existing=db.scalar(select(func.count(Event.id))) or 0
    if existing>0: return {"created":0,"message":"Events already exist; demo seed did not duplicate them."}
    now=datetime.now(timezone.utc); normal_types=["web_request","dns_query","successful_login","file_access"]
    for i in range(60):
        ts=now-timedelta(minutes=60-i)
        if i%12==0: typ,auth,ip="failed_login","failed","203.0.113.77"
        elif i%17==0: typ,auth,ip="unauthorized_access","denied","198.51.100.91"
        elif i%19==0: typ,auth,ip="high_request_volume",None,"198.51.100.42"
        else: typ,auth,ip=normal_types[i%len(normal_types)],("success" if i%4==0 else None),f"192.0.2.{10+i%15}"
        data={"timestamp":ts,"source_ip":ip,"destination_ip":"192.0.2.10","source_port":45000+i,"destination_port":8080 if typ=="high_request_volume" else 443,"protocol":"TCP","event_type":typ,"username":"demo-user" if "login" in typ else None,"auth_result":auth,"request_count":750 if typ=="high_request_volume" else 1,"bytes_sent":512+i*5,"duration":0.02*i,"raw":{"demo":True,"sequence":i+1},"source":"demo_seed","simulated":False}
        process_event(db,data,"seed-demo")
    audit(db,user.username,"demo.seed","event_batch",context={"requested":60});db.commit();return {"created":60,"message":"Demo events passed through the standard detection pipeline."}
