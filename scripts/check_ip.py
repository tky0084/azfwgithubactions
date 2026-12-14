from common import *
import ipaddress,re

def resolve(fqdn,sid):
    if not re.fullmatch(r'[A-Za-z0-9_.-]+',fqdn): return []
    f=fqdn.rstrip('.')
    queries=[f'''dnsresources | where type =~ 'microsoft.network/privatednszones/a' | extend zone=extract(@'/privateDnsZones/([^/]+)/',1,id) | mv-expand record=properties.aRecords | extend fqdn=strcat(name,'.',zone), ipv4Address=tostring(record.ipv4Address) | where fqdn =~ '{f}' | project ipv4Address''',f'''resources | where type =~ 'microsoft.network/networkinterfaces' | mv-expand conf=properties.ipConfigurations | mv-expand fqdn=conf.properties.privateLinkConnectionProperties.fqdns | where tostring(fqdn) =~ '{f}' | project ipv4Address=tostring(conf.properties.privateIPAddress)''']
    for q in queries:
        # tenant内の閲覧可能サブスクリプションを検索。結果が多い場合は安全側で停止。
        out=az('graph','query','-q',q,'--first','1000')
        if out.get('skip_token') or out.get('skipToken') or out.get('total_records',0)>len(out['data']): raise RuntimeError('ARG結果のページングが必要')
        ips=sorted({x['ipv4Address'] for x in out['data'] if x.get('ipv4Address')})
        if ips: return ips
    return []
def destination(r,sid):
    if r['rule_type']=='アプリケーションルール' or r.get('destination_type')=='FQDN':
        out=[]
        for f in r['destination_fqdn']:
            ips=resolve(f,sid); out.extend(ips or ['Notfound:'+f])
        return out
    if r.get('destination_type')!='IPv4': raise ValueError('未定義の宛先種別')
    return r['destination_ip']
def inspect(s,label,sid,ips):
    nets=az('network','vnet','list','--subscription',sid); names=set(); all_ok=bool(ips)
    if not ips: check(s,label,False,'IP入力なし')
    for ip in ips:
        matches=[]
        try:
            n=ipaddress.IPv4Network(ip,strict=False)
            for v in nets:
                if not any(n.subnet_of(ipaddress.IPv4Network(p)) for p in v['addressSpace']['addressPrefixes'] if ':' not in p): continue
                for sub in v.get('subnets',[]):
                    prefixes=sub.get('addressPrefixes') or [sub.get('addressPrefix')]
                    if any(p and ':' not in p and n.subnet_of(ipaddress.IPv4Network(p)) for p in prefixes): matches.append(sub['name'])
        except ValueError: pass
        names.update(matches); ok=bool(matches); all_ok &= check(s,label+' '+ip,ok,', '.join(matches) or 'Notfound / サブネット範囲外')
    return all_ok,sorted(names)
def run(s,r):
    if r['request_type'] not in ('新規','追加・変更','追加','変更'): s['decision']='HEARING'; return
    d=r['traffic_derection']; t=r['destination_system_type']; sid=s['source_subscription_id']
    if d not in ('アウトバウンド','インバウンド'): raise ValueError('未定義の通信方向')
    if r['rule_type'] not in ('ネットワークルール','アプリケーションルール'): raise ValueError('未定義のルール種別')
    a,s['source_subnets']=inspect(s,'申請元IP範囲',sid,r['source_ip'] if d=='アウトバウンド' else destination(r,sid))
    s['destination_subnets']=[]
    if t=='AzureSpoke環境':
        ds=s['destination_subscription_id']; q=f"resourcecontainers | where type =~ 'microsoft.resources/subscriptions' | where subscriptionId =~ '{ds}' | project chain=properties.managementGroupAncestorsChain"
        rows=az('graph','query','-q',q)['data']; chain=rows[0]['chain'] if len(rows)==1 else []
        if not chain: raise RuntimeError('親管理グループ未取得')
        s['destSubEnv']=chain[0]['name']; check(s,'対向先親管理グループ',True,s['destSubEnv'])
        b,s['destination_subnets']=inspect(s,'対向先IP範囲',ds,r['source_ip'] if d=='インバウンド' else destination(r,ds))
    elif t=='インターネット': b=check(s,'対向先IP範囲',d=='アウトバウンド','NotRequired' if d=='アウトバウンド' else 'インターネットからのインバウンド')
    else:
        b=check(s,'対向先環境情報',bool(r.get('destination_environment')) and (r.get('destination_platform') not in ('C-MAC','G-MAC') or bool(r.get('subnet_name_cmac_gmac'))),'申請情報のみ確認')
        s['destSubEnv']=r.get('destination_environment')
    s['destIPcheckResult']='OK' if b else 'NG'; s['ResultSystemcheck']='OK' if a and b else 'NG'
    if not (a and b): s['decision']='HEARING'
if __name__=='__main__': stage(run)
