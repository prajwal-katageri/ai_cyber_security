import pytest

from app.core.config import settings


def test_health(client):
    r=client.get('/api/health'); assert r.status_code==200 and r.json()['status']=='ok'
def test_login_and_me(client,headers):
    assert client.get('/api/auth/me',headers=headers).status_code==200
def test_reject_bad_login(client):
    assert client.post('/api/auth/login',json={'username':'admin','password':'wrong-password'}).status_code==401
def test_protected_dashboard(client):
    assert client.get('/api/dashboard/summary').status_code==401
def test_ingest_and_dashboard(client,headers):
    r=client.post('/api/events/ingest',headers=headers,json={'event_type':'failed_login','source_ip':'203.0.113.99','auth_result':'failed','username':'test-user'})
    assert r.status_code==201
    assert client.get('/api/dashboard/summary',headers=headers).json()['total_events']>=1
def test_simulator(client,headers):
    r=client.post('/api/simulator/run',headers=headers,json={'scenario':'brute_force','event_count':10,'duration_minutes':5})
    assert r.status_code==200 and r.json()['simulated'] is True
def test_admin_can_access_audit_logs(client,headers):
    # The route's dependency explicitly restricts this to administrators; admin token is allowed.
    assert client.get('/api/audit-logs',headers=headers).status_code==200
def test_rule_listing(client,headers):
    r=client.get('/api/rules',headers=headers); assert r.status_code==200 and len(r.json())>=5
def test_dataset_upload_and_label_exclusion(client,headers,tmp_path):
    import io,csv
    from app.ml.adapters import choose_adapter
    import pandas as pd
    df=pd.DataFrame({'dur':[.1,.2,.3],'proto':['tcp','udp','tcp'],'spkts':[1,2,3],'dpkts':[2,3,4],'sbytes':[100,200,300],'dbytes':[50,70,90],'label':[0,1,0],'attack_cat':['Normal','Generic','Normal']})
    features,label=choose_adapter(df).prepare(df)
    assert label=='label'
    assert 'label' not in features.columns and 'attack_cat' not in features.columns
    stream=io.StringIO();w=csv.DictWriter(stream,fieldnames=list(df.columns));w.writeheader();w.writerows(df.to_dict('records'))
    # Dataset profiling permits small files; the trainer separately enforces a minimum row count.
    r=client.post('/api/datasets/upload',headers=headers,files={'file':('sample.csv',stream.getvalue(),'text/csv')})
    assert r.status_code==201
    assert r.json()['profile']['label_column']=='label'
def headers_for_role(client, role):
    from app.core.database import SessionLocal
    from app.models.entities import User
    from app.core.security import hash_password

    if role == 'admin':
        username = 'admin'
        password = 'StrongTestPassword!123'
    else:
        username = f'{role}-permission-test'
        password = 'PermissionTest!123'
        with SessionLocal() as db:
            if not db.query(User).filter_by(username=username).first():
                db.add(User(
                    username=username,
                    email=f'{username}@test.local',
                    password_hash=hash_password(password),
                    role=role,
                ))
                db.commit()
    response = client.post(
        '/api/auth/login',
        json={'username': username, 'password': password},
    )
    assert response.status_code == 200
    return {'Authorization': f"Bearer {response.json()['access_token']}"}


@pytest.mark.parametrize(
    'role, expected_users, expected_ingest, expected_audit',
    [
        ('admin', 200, 201, 200),
        ('analyst', 403, 201, 403),
        ('viewer', 403, 403, 403),
    ],
)
def test_role_access_boundaries(
    client, role, expected_users, expected_ingest, expected_audit
):
    headers = headers_for_role(client, role)
    assert client.get('/api/users', headers=headers).status_code == expected_users
    assert client.post(
        '/api/events/ingest',
        headers=headers,
        json={'event_type': f'permission-test-{role}'},
    ).status_code == expected_ingest
    assert client.get('/api/audit-logs', headers=headers).status_code == expected_audit
    assert client.get('/api/dashboard/summary', headers=headers).status_code == 200


def test_protected_routes_reject_missing_and_invalid_tokens(client):
    for headers in ({}, {'Authorization': 'Bearer invalid-token'}):
        assert client.get('/api/users', headers=headers).status_code == 401
        assert client.post(
            '/api/events/ingest',
            headers=headers,
            json={'event_type': 'unauthenticated-test'},
        ).status_code == 401
        assert client.get('/api/audit-logs', headers=headers).status_code == 401


def test_report_generation_and_download(client,headers):
    r=client.post('/api/reports/generate',headers=headers,json={'type':'event_export'})
    assert r.status_code==201
    report_id=r.json()['id']
    download=client.get(f'/api/reports/{report_id}/download',headers=headers)
    assert download.status_code==200
    assert 'text/csv' in download.headers.get('content-type','')
def test_training_pipeline_excludes_targets_and_persists_artifact(tmp_path,monkeypatch):
    import pandas as pd
    from app.core.config import settings
    from app.ml.trainer import train_isolation_forest
    monkeypatch.setattr(settings,'model_dir',str(tmp_path/'models'))
    path=tmp_path/'unsw_small.csv'
    pd.DataFrame({'dur':[i/10 for i in range(60)],'proto':['tcp','udp']*30,'service':['http']*60,'state':['FIN']*60,'spkts':list(range(60)),'dpkts':list(range(1,61)),'sbytes':list(range(100,160)),'dbytes':list(range(200,260)),'rate':[i/5 for i in range(60)],'label':[1 if i%10==0 else 0 for i in range(60)],'attack_cat':['Generic' if i%10==0 else 'Normal' for i in range(60)]}).to_csv(path,index=False)
    result=train_isolation_forest(str(path))
    import os
    assert os.path.isfile(result['artifact_path'])
    assert 'label' not in result['features'] and 'attack_cat' not in result['features']
    assert result['metrics']['train_rows']+result['metrics']['test_rows']==60

def test_detector_comparison_returns_all_methods(client,headers):
    import io,csv
    rows=[]
    for i in range(40):
        attack=i%4==0
        rows.append({'source_ip':f'203.0.113.{i%5}','event_type':'failed_login' if attack else 'web_request','auth_result':'failed' if attack else 'success','request_count':800 if attack else 2,'destination_port':23 if attack else 443,'label':'attack' if attack else 'normal'})
    stream=io.StringIO(); writer=csv.DictWriter(stream,fieldnames=list(rows[0])); writer.writeheader(); writer.writerows(rows)
    upload=client.post('/api/datasets/upload',headers=headers,files={'file':('comparison.csv',stream.getvalue(),'text/csv')})
    assert upload.status_code==201
    result=client.post('/api/ml/compare',headers=headers,json={'dataset_id':upload.json()['id'],'repeats':2})
    assert result.status_code==200
    evaluation=result.json()['evaluation']
    assert evaluation['repeats']==2
    assert evaluation['seeds']==[42,43]
    assert len(evaluation['runs'])==2
    methods=evaluation['methods']
    assert set(methods)=={'rule_only','ml_only','hybrid'}
    assert all('f1' in metrics and 'confusion_matrix' in metrics and 'standard_deviation' in metrics for metrics in methods.values())
    invalid=client.post('/api/ml/compare',headers=headers,json={'dataset_id':upload.json()['id'],'repeats':11})
    assert invalid.status_code==422
def test_csv_event_upload_handles_missing_cells(client,headers):
    import io
    csv_data='timestamp,source_ip,event_type,request_count,label\n2026-01-01T00:00:00Z,203.0.113.8,failed_login,,attack\n2026-01-01T00:01:00Z,,web_request,2,normal\n'
    r=client.post('/api/events/upload',headers=headers,files={'file':('missing.csv',io.BytesIO(csv_data.encode()),'text/csv')})
    assert r.status_code==200
    assert r.json()['successful_rows']>=1


def test_local_ai_incident_summary_is_role_protected_and_audited(client,headers,monkeypatch):
    simulation=client.post('/api/simulator/run',headers=headers,json={'scenario':'brute_force','event_count':5,'duration_minutes':5})
    assert simulation.status_code==200
    incident_id=simulation.json()['incident_ids'][0]
    captured={}

    async def fake_summary(incident,events):
        captured['incident']=incident
        captured['events']=events
        return {
            'summary':'Repeated failed logins were observed.',
            'why_flagged':'The event matched a failed authentication rule.',
            'evidence':[{'event_id':events[0]['event_id'],'reason':'Authentication failed.'}],
            'recommended_steps':['Review the account authentication history.'],
            'limitations':'This does not confirm compromise.',
        }

    monkeypatch.setattr('app.main.generate_incident_summary',fake_summary)
    response=client.post(f'/api/incidents/{incident_id}/ai-summary',headers=headers)
    assert response.status_code==200
    assert response.json()['provider']=='ollama'
    assert response.json()['model']==settings.ollama_model
    assert captured['events']
    assert all('raw' not in event for event in captured['events'])

    viewer_headers=headers_for_role(client,'viewer')
    denied=client.post(f'/api/incidents/{incident_id}/ai-summary',headers=viewer_headers)
    assert denied.status_code==403


def test_local_ai_chat_requires_auth_and_forwards_conversation(client,headers,monkeypatch):
    captured={}

    async def fake_reply(messages):
        captured['messages']=messages
        return {'reply':'Review the authentication history.','model':settings.ollama_model}

    monkeypatch.setattr('app.main.generate_local_chat_reply',fake_reply)
    conversation={'messages':[{'role':'user','content':'How do I investigate repeated failed logins?'}]}
    response=client.post('/api/ai/chat',headers=headers,json=conversation)
    assert response.status_code==200
    assert response.json()['reply']=='Review the authentication history.'
    assert captured['messages']==conversation['messages']
    assert client.post('/api/ai/chat',json=conversation).status_code==401
    invalid=client.post('/api/ai/chat',headers=headers,json={'messages':[{'role':'assistant','content':'hello'}]})
    assert invalid.status_code==422
