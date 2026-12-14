import json
import os
from pathlib import Path

ENV = {'Production': ('prod','本番'), 'Staging': ('stg','検証'), 'Sandbox': ('dev','開発')}
DEC = {'NORMAL_APPROVAL':'OK','ESCALATE':'エスカレーション必要','HEARING':'ヒアリング必要','ERROR':'ヒアリング必要（処理エラー）'}
CHECKS = [('セキュリティチェックリスト','セキュリティチェックリスト'),('異なる環境間の通信の有無','環境間通信'),('ProtectSubnetの通信','ProtectSubnet'),('Private×Private','Private×Private / Public×Private'),('最小範囲','最小範囲'),('22・3389番通信','22・3389番通信')]

def display(v):
    if v is None or v == '': return '判定不可'
    if isinstance(v,list): v = ', '.join(map(str,v)) or 'なし'
    return str(v).replace('&','&amp;').replace('<','&lt;').replace('>','&gt;').replace('\n',' ').replace('\r',' ').replace('*','\\*').replace('|','&#124;')

def field(k,v): return f'- {display(k)}：{display(v)}'
def result(v): return v if v in ('OK','NG') else '判定不可'
def values(v): return [x.strip() for x in v.split(',')] if isinstance(v,str) else v if isinstance(v,list) else []
def check_result(s,item):
    return next((result(x.get('result')) for x in reversed(s.get('checks',[])) if x.get('item') == item),'判定不可')

def ip_lines(s,key,inputs,label):
    lines=[]
    for value in inputs:
        rows=[x for x in s.get(key,[]) if x['input']==value]
        details=[]
        for row in rows:
            status=row['result']; detail=row['detail']
            if status=='OK' and row['matches']:
                detail=', '.join(m['vnet_name']+' / '+m['subnet_name'] for m in row['matches'])
                if row['kind']=='FQDN': detail+=f'（名前解決：{row["ip"]}）'
            elif status=='NG': detail=f'NG（{detail}）'
            elif status=='判定不可': detail=f'判定不可（{detail}）'
            details.append(detail)
        lines.append(field(f'{label}({value})',' / '.join(dict.fromkeys(details)) or '判定不可'))
    return lines

def priority(s):
    if s.get('rule_collection_priority') is not None: return s['rule_collection_priority']
    if s.get('rule_collection_expected_priority') is not None: return f'{s["rule_collection_expected_priority"]}（指定値・未確定）'
    candidates=sorted({x['candidate_priority'] for x in s.get('rule_collection_priority_candidates',[]) if x.get('available') and x.get('candidate_priority') is not None})
    return ', '.join(map(str,candidates))+'（候補・未確定）' if candidates else '未確定'

def render(s):
    r=s.get('request',{}); env=ENV.get(s.get('sourceSubEnv'),('判定不可','判定不可'))
    lines=['# 総合精査結果','', '**判定結果：'+DEC.get(s.get('decision'),'判定不可')+'**','']
    if s.get('decision') in ('HEARING','ERROR') and s.get('restricted_decision')=='ESCALATE': lines+=['※ エスカレーションも必要','']
    lines+=['# 申請元情報','',field('申請元サブスクリプション名',s.get('source_subscription_name') or r.get('source_subscription_name')),field('申請者RBAC確認結果',result(s.get('srcRBAC'))),field('申請元サブスクリプションの環境',env[0]),'','# 対向先システム情報','',field('対向先システム区分',r.get('destination_system_type')),field('対向先プラットフォーム',r.get('destination_platform'))]
    if r.get('destination_system_type')=='AzureSpoke環境': lines.append(field('対向先サブスクリプションRBAC',result(s.get('destRBAC'))))
    lines += [field('プライベート・パブリック',r.get('private_or_public')),'','## IPアドレス・サブネット確認結果','']
    app=r.get('rule_type')=='アプリケーションルール'; net=r.get('rule_type')=='ネットワークルール'
    fqdn=app or r.get('destination_type')=='FQDN'; ipv4=net and r.get('destination_type')=='IPv4'
    lines+=ip_lines(s,'source_ip_results',values(r.get('source_ip')),'送信元IP')
    if fqdn: lines+=ip_lines(s,'destination_ip_results',values(r.get('destination_fqdn')),'宛先FQDN')
    elif ipv4: lines+=ip_lines(s,'destination_ip_results',values(r.get('destination_ip')),'宛先IP')
    lines+=['','# 制限された通信の確認','']
    for label,item in CHECKS:
        lines.append(field(label,check_result(s,item)))
        if item=='22・3389番通信' and net:
            ports={x['port']:x['result'] for x in s.get('port_results',[])}
            for p in values(r.get('port_net')): lines.append('  '+field(f'ポート番号({p})',result(ports.get(p))))
    status=s.get('rule_collection_status'); name=s.get('rule_collection_name') or '未確定'
    if status=='新規作成': name+='（新規作成）'
    protocols=values(r.get('protocol_net')) if net else values(r.get('protocol_app')) if app else None
    ports=values(r.get('port_net')) if net else [x.partition(':')[2] for x in protocols if ':' in x] if app else None
    fields=[('環境区分',env[1]),('AzureFirewallポリシー名',s.get('firewall_policy_name')),('ルール区分',r.get('rule_type')),('新規作成の要否',{'既存':'不要','新規作成':'必要'}.get(status)),('規則コレクション名',name),('優先度',priority(s)),('Allow/Deny','Allow'),('ルール名',s.get('firewall_rule_name') or r.get('new_rule_no' if r.get('request_type')=='新規' else 'target_rule_name')),('ルールの存在有無',s.get('firewall_rule_status')),('送信元IPアドレス',values(r.get('source_ip'))),('ポート',ports),('プロトコル',protocols),('宛先IPアドレス',values(r.get('destination_ip')) if ipv4 else '対象外' if fqdn else None),('宛先FQDN',values(r.get('destination_fqdn')) if fqdn else '対象外' if ipv4 else None)]
    lines+=['','# ルール作成パラメータ','']+[field(k,v) for k,v in fields]
    if s.get('policy_target_provisional'): lines+=['','※ 格納先は暫定候補です。制限通信の確認後に確定してください。']
    if s.get('decision')=='HEARING' and s.get('firewall_guidance_reason'): lines+=['','※ '+display(s['firewall_guidance_reason'])]
    lines+=['','※ 承認・確認完了までルール投入不可。']
    return '\n'.join(lines)+'\n'

def main():
    summary=render(json.loads(Path('approval-state.json').read_text(encoding='utf-8')))
    print(summary)
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'],'a',encoding='utf-8') as f: f.write(summary)

if __name__=='__main__': main()
