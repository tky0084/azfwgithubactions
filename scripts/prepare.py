from common import *
s={'decision':'CONTINUE','checks':[],'request':{}}
try:
    r=json.loads(os.environ['REQUEST_DATA']); assert isinstance(r,dict)
    for k in ('source_ip','destination_ip','destination_fqdn','port_net','protocol_net','protocol_app'):
        r[k]=values(r[k]) if r.get(k) else []
    for k in ('jira_issue_key','reporter','request_type','traffic_derection','rule_type','source_subscription_name','destination_system_type'):
        if not isinstance(r.get(k),str) or not r[k].strip(): raise ValueError('必須項目: '+k)
    s['request']=r
except Exception as e:
    s['decision']='ERROR'; s['checks'].append({'item':'入力確認','result':'ERROR','detail':str(e)})
STATE.write_text(json.dumps(s,ensure_ascii=False,indent=2))
