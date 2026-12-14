from common import *
def assigned(sid, person):
    # Jiraの表示名部分で照合。重複名は承認しない。
    name=person.split('[')[0].strip()
    users=az('ad','user','list','--filter',"displayName eq '"+name.replace("'","''")+"'")
    if len(users)!=1: return False,'表示名が未検出または重複'
    uid=users[0]['id']
    rows=az('role','assignment','list','--subscription',sid,'--all','--fill-principal-name','false')
    # 直接割当のみ。グループ・上位MG継承は対象外。
    hits=[x['scope'] for x in rows if x.get('principalId','').lower()==uid.lower() and (x['scope'].lower()==('/subscriptions/'+sid).lower() or x['scope'].lower().startswith(('/subscriptions/'+sid+'/').lower()))]
    return bool(hits), ', '.join(hits) or '直接割当なし'
def run(s,r):
    sid=subscription(r['source_subscription_name']); s['source_subscription_id']=sid
    ok,detail=assigned(sid,r['reporter']); s['srcRBAC']='OK' if check(s,'申請者RBAC',ok,detail) else 'NG'
    t=r['destination_system_type']
    if t=='インターネット': ok,detail=True,'確認不要'
    elif t=='クラウド・オンプレミス環境':
        ok=bool(r.get('destination_system_contact_person') and '@' in r.get('destination_system_contact_email','')); detail='連絡先の入力確認（本人性は未確認）'
    elif t=='AzureSpoke環境':
        s['destination_subscription_id']=subscription(r['destination_subscription_name']); ok,detail=assigned(s['destination_subscription_id'],r['destination_system_contact_person'])
    else: raise ValueError('未定義の対向先種別')
    s['destRBAC']='OK' if check(s,'対向先承認者RBAC',ok,detail) else 'NG'
    s['ResultRBAC']='OK' if s['srcRBAC']==s['destRBAC']=='OK' else 'NG'
    if s['ResultRBAC']=='NG': s['decision']='RETURN'
if __name__=='__main__': stage(run)
