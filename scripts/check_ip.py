from common import *
import ipaddress
import re
from uuid import UUID

PRIVATE = [ipaddress.IPv4Network(x) for x in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]

def graph(q, *args):
    out = az('graph', 'query', '-q', q, '--first', '1000', *args)
    if out.get('skip_token') or out.get('skipToken') or out.get('total_records', 0) > len(out['data']):
        raise RuntimeError('ARG結果のページングが必要')
    return out['data']

def resolve(fqdn, sid):
    if not re.fullmatch(r'[A-Za-z0-9_.-]+', fqdn): return []
    f = fqdn.rstrip('.')
    queries = [f"dnsresources | where type =~ 'microsoft.network/privatednszones/a' | extend zone=extract(@'/privateDnsZones/([^/]+)/',1,id) | mv-expand record=properties.aRecords | extend fqdn=strcat(name,'.',zone), ipv4Address=tostring(record.ipv4Address) | where fqdn =~ '{f}' | project ipv4Address", f"resources | where type =~ 'microsoft.network/networkinterfaces' | mv-expand conf=properties.ipConfigurations | mv-expand fqdn=conf.properties.privateLinkConnectionProperties.fqdns | where tostring(fqdn) =~ '{f}' | project ipv4Address=tostring(conf.properties.privateIPAddress)"]
    for q in queries:
        # 共有Private DNS Zoneも検索する従来仕様。
        ips = sorted({x['ipv4Address'] for x in graph(q) if x.get('ipv4Address')})
        if ips: return ips
    return []

def subscription_environment(sid):
    sid = str(UUID(sid))
    q = f"resourcecontainers | where type =~ 'microsoft.resources/subscriptions' | where subscriptionId =~ '{sid}' | project chain=properties.managementGroupAncestorsChain"
    rows = graph(q, '--subscriptions', sid)
    chain = rows[0].get('chain') if len(rows) == 1 else None
    allowed = {x.casefold(): x for x in ('Production', 'Sandbox', 'Staging')}
    matches = {allowed[v.casefold()] for mg in (chain or []) for v in (mg.get('name'), mg.get('displayName')) if isinstance(v, str) and v.casefold() in allowed}
    if len(matches) != 1: raise RuntimeError('環境管理グループを一意に特定できません: ' + sid)
    return matches.pop()

def inspect(s, label, sid, inputs, kind, mode):
    nets = az('network', 'vnet', 'list', '--subscription', sid) if mode == 'private' else []
    rows = []
    for value in inputs:
        ips = resolve(value, sid) if kind == 'FQDN' and mode == 'private' else [value if kind == 'IPv4' else None]
        for ip in ips or [None]:
            row = {'input': value, 'kind': kind, 'ip': ip, 'matches': [], 'result': 'NG', 'detail': ''}
            if mode == 'external':
                row.update(result='判定不可', detail='Azure VNet確認対象外')
            elif mode == 'public' and kind == 'FQDN':
                row.update(result='OK', detail='パブリック通信のため名前解決不要')
            else:
                try:
                    n = ipaddress.IPv4Network(ip or '', strict=False)
                    if mode == 'public':
                        ok = not any(n.overlaps(p) for p in PRIVATE)
                        row.update(result='OK' if ok else 'NG', detail='RFC1918範囲外（VNet確認対象外）' if ok else 'パブリック通信にプライベートIPを指定')
                    else:
                        for v in nets:
                            if not any(n.subnet_of(ipaddress.IPv4Network(p)) for p in v['addressSpace']['addressPrefixes'] if ':' not in p): continue
                            for sub in v.get('subnets', []):
                                prefixes = sub.get('addressPrefixes') or [sub.get('addressPrefix')]
                                if any(p and ':' not in p and n.subnet_of(ipaddress.IPv4Network(p)) for p in prefixes):
                                    row['matches'].append({'vnet_name': v['name'], 'vnet_id': v.get('id'), 'subnet_name': sub['name'], 'subnet_id': sub.get('id')})
                        if row['matches']:
                            row.update(result='OK', detail=', '.join(m['vnet_name'] + ' / ' + m['subnet_name'] for m in row['matches']))
                        else: row['detail'] = 'サブネット範囲外'
                except ValueError:
                    row['detail'] = '名前解決不可' if ip is None else 'IPv4形式不正'
            rows.append(row)
            item = label.replace('IP範囲', 'FQDN範囲') if kind == 'FQDN' else label
            check(s, f'{item} {value}', None if row['result'] == '判定不可' else row['result'] == 'OK', row['detail'])
    if not inputs: check(s, label, False, '入力なし')
    return rows

def run(s, r):
    if r['request_type'] not in ('新規','追加・変更','追加','変更'):
        s['decision'] = 'HEARING'; return
    d, t = r['traffic_derection'], r['destination_system_type']
    if d not in ('アウトバウンド','インバウンド'): raise ValueError('未定義の通信方向')
    if r['rule_type'] not in ('ネットワークルール','アプリケーションルール'): raise ValueError('未定義のルール種別')
    sid = s['source_subscription_id']; ds = s.get('destination_subscription_id')
    s['sourceSubEnv'] = subscription_environment(sid)
    s['destSubEnv'] = subscription_environment(ds) if t == 'AzureSpoke環境' else r.get('destination_environment')
    kind = 'FQDN' if r['rule_type'] == 'アプリケーションルール' else r.get('destination_type')
    if kind not in ('IPv4','FQDN'): raise ValueError('未定義の宛先種別')
    public = r.get('private_or_public') == 'パブリック通信'
    if t == 'AzureSpoke環境' and r.get('private_or_public') not in ('プライベート通信','パブリック通信'): raise ValueError('通信区分不正')
    outbound = d == 'アウトバウンド'
    src_sid, dst_sid = (sid, ds) if outbound else (ds, sid)
    src_mode = 'private' if outbound or t == 'AzureSpoke環境' else 'external'
    dst_mode = ('public' if public and t == 'AzureSpoke環境' else 'private') if not outbound or t == 'AzureSpoke環境' else 'external'
    src_label, dst_label = ('申請元IP範囲','対向先IP範囲') if outbound else ('対向先IP範囲','申請元IP範囲')
    src = inspect(s, src_label, src_sid, r['source_ip'], 'IPv4', src_mode)
    s['source_ip_results'] = src
    dst = inspect(s, dst_label, dst_sid, r['destination_fqdn' if kind == 'FQDN' else 'destination_ip'], kind, dst_mode)
    s['destination_ip_results'] = dst
    def names(rows): return sorted({m['subnet_name'] for row in rows for m in row['matches']})
    s['source_subnets'], s['destination_subnets'] = (names(src), names(dst)) if outbound else (names(dst), names(src))
    def good(rows, mode): return bool(rows) and (mode == 'external' or all(x['result'] == 'OK' for x in rows))
    a, b = good(src, src_mode), good(dst, dst_mode)
    if t == 'インターネット' and not outbound: a = False
    elif t not in ('AzureSpoke環境','インターネット'):
        external_ok = bool(r.get('destination_environment')) and (r.get('destination_platform') not in ('C-MAC','G-MAC') or bool(r.get('subnet_name_cmac_gmac')))
        if outbound: b = b and external_ok
        else: a = a and external_ok
    s['destIPcheckResult'] = 'OK' if (b if outbound else a) else 'NG'
    s['ResultSystemcheck'] = 'OK' if a and b else 'NG'
    if not (a and b): s['decision'] = 'HEARING'

if __name__ == '__main__': stage(run, allowed_decisions=('CONTINUE','HEARING'), preserve_decision=True, result_key='ResultSystemcheck')
