import csv, random
from datetime import datetime,timezone,timedelta
random.seed(42)
fields=['timestamp','source_ip','destination_ip','source_port','destination_port','protocol','event_type','username','auth_result','request_count','bytes_sent','duration','label']
now=datetime.now(timezone.utc)
with open('datasets/demo_security_events.csv','w',newline='',encoding='utf-8') as f:
 w=csv.DictWriter(f,fieldnames=fields);w.writeheader()
 for i in range(500):
  suspicious=i%20==0 or i%31==0
  w.writerow({'timestamp':(now-timedelta(minutes=500-i)).isoformat(),'source_ip':f'192.0.2.{random.randint(1,50)}' if not suspicious else '203.0.113.77','destination_ip':'192.0.2.10','source_port':random.randint(20000,65000),'destination_port':4444 if suspicious and i%2 else 443,'protocol':random.choice(['TCP','UDP','TCP','HTTP']),'event_type':random.choice(['web_request','successful_login','dns_query']) if not suspicious else random.choice(['failed_login','unauthorized_access','high_request_volume']),'username':random.choice(['demo-user','service-account','admin']) if i%3 else '', 'auth_result':'failed' if suspicious and i%2 else 'success','request_count':random.randint(1,20) if not suspicious else random.randint(500,1200),'bytes_sent':random.randint(100,8000) if not suspicious else random.randint(50000,500000),'duration':round(random.random()*3,3),'label':'attack' if suspicious else 'normal'})
print('Wrote datasets/demo_security_events.csv (500 synthetic rows).')
