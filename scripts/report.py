import json
import os
from pathlib import Path

ENV = {'Production': ('prod','本番'), 'Staging': ('stg','検証'), 'Sandbox': ('dev','開発')}
DEC = {'NORMAL_APPROVAL':'OK','ESCALATE':'エスカレーション必要','HEARING':'ヒアリング必要','ERROR':'処理エラー','COLLECTION_CHECK':'規則コレクションを確認'}
CHECKS = [('セキュリティチェックリスト','セキュリティチェックリスト'),('異なる環境間の通信の有無','環境間通信'),('ProtectSubnetの通信','ProtectSubnet'),('Private×Private','Private×Private / Public×Private'),('最小範囲','最小範囲'),('22・3389番通信','22・3389番通信')]

def display(v):
    if v is None or v == '': return '判定不可'
    if isinstance(v,list): v = ', '.join(map(str,v)) or 'なし'
    return str(v).replace('&','&amp;').replace('<','&lt;').replace('>','&gt;').replace('\n',' ').replace('\r',' ').replace('*','\\*').replace('|','&#124;')

def result(v): return v if v in ('OK','NG') else '判定不可'
def section_result(v):
    return {'OK':'OK','NG':'ヒアリング必要','NORMAL_APPROVAL':'OK',
            'ESCALATE':'エスカレーション必要','HEARING':'ヒアリング必要',
            'COLLECTION_CHECK':'規則コレクションを確認','ERROR':'処理エラー',
            'SKIP':'未実施','対象外':'対象外'}.get(v,'判定不可')

def stage_result(s, key, stage_name):
    if any(x.get('item') == stage_name and x.get('result') == 'ERROR' for x in s.get('checks', [])):
        return '処理エラー'
    return section_result(s.get(key))

def values(v): return [x.strip() for x in v.split(',')] if isinstance(v,str) else v if isinstance(v,list) else []
def check_result(s,item):
    return next((result(x.get('result')) for x in reversed(s.get('checks',[])) if x.get('item') == item),'判定不可')

def table(headers, rows):
    return ['| ' + ' | '.join(map(display, headers)) + ' |',
            '| ' + ' | '.join(['---'] * len(headers)) + ' |'] + [
        '| ' + ' | '.join(map(display, row)) + ' |' for row in rows]

def ip_rows(s, key, inputs, label):
    rows = []
    for value in inputs:
        target = f'{label} ({value})'
        records = [x for x in s.get(key, []) if x.get('input') == value]
        if not records:
            rows.append((target, '判定不可', '判定不可', '判定不可' if label == '宛先FQDN' else '対象外', '判定不可'))
        for row in records:
            status = result(row.get('result'))
            detail = row.get('detail') or '判定不可'
            resolved = (row.get('ip') or detail) if row.get('kind') == 'FQDN' else '対象外'
            matches = row.get('matches') or []
            if matches:
                for m in matches:
                    rows.append((target, m.get('vnet_name'), m.get('subnet_name'), resolved, status))
            else:
                location = '対象外' if status == 'OK' or '確認対象外' in detail else '未確認'
                rows.append((target, location, location, resolved, f'{status}（{detail}）'))
    return rows

def priority(s):
    if s.get('rule_collection_priority') is not None: return s['rule_collection_priority']
    if s.get('rule_collection_expected_priority') is not None: return f'{s["rule_collection_expected_priority"]}（指定値・未確定）'
    candidates=sorted({x['candidate_priority'] for x in s.get('rule_collection_priority_candidates',[]) if x.get('available') and x.get('candidate_priority') is not None})
    return ','.join(map(str,candidates))+'（候補・未確定）' if candidates else '未確定'

def overall_result(s):
    # 総合判定と各工程の独立した判定から、必要な対応を集約する。
    statuses = {s.get('decision'), s.get('restricted_decision'),
                s.get('ResultFirewallPolicyCheck')}
    stages = [stage_result(s, key, name) for key, name in (
        ('ResultRBAC', 'check_rbac'),
        ('ResultEnvironmentCheck', 'check_rbac'),
        ('ResultSystemcheck', 'check_ip'),
        ('restricted_decision', 'check_restricted'),
        ('ResultFirewallPolicyCheck', 'check_firewall_policy'))]
    labels = []
    if s.get('restricted_hearing_required') or 'HEARING' in statuses or 'ヒアリング必要' in stages:
        labels.append('ヒアリング必要')
    if 'ESCALATE' in statuses:
        labels.append('エスカレーション必要')
    if 'COLLECTION_CHECK' in statuses:
        labels.append('規則コレクションを確認')
    if 'ERROR' in statuses or '処理エラー' in stages:
        labels.append('処理エラー')
    if any(x in ('判定不可', '未実施') for x in stages) or s.get('decision') in (None, 'CONTINUE'):
        labels.append('未確認項目あり')
    if not labels:
        return 'OK' if s.get('decision') == 'NORMAL_APPROVAL' and all(x == 'OK' for x in stages) else '判定不可'
    return '、'.join(labels)

def render(s):
    r=s.get('request',{}); env=ENV.get(s.get('sourceSubEnv'),('判定不可','判定不可'))
    lines=['# 総合精査結果','', '**判定結果：'+overall_result(s)+'**','']
    src = result(s.get('srcRBAC'))
    dst = result(s.get('destRBAC')) if r.get('destination_system_type') == 'AzureSpoke環境' else '対象外'
    lines += ['# RBAC確認', '', f'**判定：{stage_result(s, "ResultRBAC", "check_rbac")}**', '', '## 申請元サブスクリプション情報', '', f'**判定：{section_result(src)}**', '']
    lines += table(('確認項目', '確認結果'), [
        ('申請元サブスクリプション名', s.get('source_subscription_name') or r.get('source_subscription_name')),
        ('申請者RBAC確認結果', src), ('申請元サブスクリプションの環境', env[0])])
    lines += ['', '## 対向先システム情報', '', f'**判定：{section_result(dst)}**', '']
    lines += table(('確認項目', '確認結果'), [
        ('対向先システム区分', r.get('destination_system_type')),
        ('対向先プラットフォーム', r.get('destination_platform')),
        ('対向先サブスクリプションRBAC', dst),
        ('プライベート・パブリック', r.get('private_or_public')),
        ('対向先サブスクリプションの環境', ENV.get(s.get('destSubEnv'), ('判定不可','判定不可'))[0] if r.get('destination_system_type') == 'AzureSpoke環境' else '対象外')])
    lines += ['', f'**環境情報取得：{section_result(s.get("ResultEnvironmentCheck"))}**']
    lines += ['', '# IPアドレス・サブネット確認結果', '', f'**判定：{stage_result(s, "ResultSystemcheck", "check_ip")}**', '']
    app=r.get('rule_type')=='アプリケーションルール'; net=r.get('rule_type')=='ネットワークルール'
    fqdn=app or r.get('destination_type')=='FQDN'; ipv4=net and r.get('destination_type')=='IPv4'
    rows = ip_rows(s,'source_ip_results',values(r.get('source_ip')),'送信元IP')
    if fqdn: rows += ip_rows(s,'destination_ip_results',values(r.get('destination_fqdn')),'宛先FQDN')
    elif ipv4: rows += ip_rows(s,'destination_ip_results',values(r.get('destination_ip')),'宛先IP')
    lines += table(('確認対象','VNet名','サブネット名','名前解決結果','判定'), rows or [('判定不可',)*5])
    lines += ['', '# 制限された通信の確認', '', f'**判定：{stage_result(s, "restricted_decision", "check_restricted")}**', '']
    lines += table(('確認項目','判定'), [(label,check_result(s,item)) for label,item in CHECKS])
    if net:
        ports = {x['port']:x['result'] for x in s.get('port_results',[])}
        lines += ['', '### ポート番号の確認結果', '']
        lines += table(('ポート番号','判定'), [(p,result(ports.get(p))) for p in values(r.get('port_net'))] or [('未入力','判定不可')])
    status=s.get('rule_collection_status'); name=s.get('rule_collection_name') or '未確定'
    if status=='新規作成': name+='（新規作成候補）'
    protocols=values(r.get('protocol_net')) if net else values(r.get('protocol_app')) if app else None
    ports=values(r.get('port_net')) if net else [x.partition(':')[2] for x in protocols if ':' in x] if app else None
    fields=[('環境区分',env[1]),('AzureFirewallポリシー名',s.get('firewall_policy_name')),('ルール区分',r.get('rule_type')),('新規作成の要否',{'既存':'不要','新規作成':'必要'}.get(status)),('規則コレクション名',name),('優先度',priority(s)),('Allow/Deny','Allow'),('ルール名',s.get('firewall_rule_name') or r.get('new_rule_no' if r.get('request_type')=='新規' else 'target_rule_name')),('ルールの存在有無',s.get('firewall_rule_status')),('送信元IPアドレス',values(r.get('source_ip'))),('ポート',ports),('プロトコル',protocols),('宛先IPアドレス',values(r.get('destination_ip')) if ipv4 else '対象外' if fqdn else None),('宛先FQDN',values(r.get('destination_fqdn')) if fqdn else '対象外' if ipv4 else None)]
    lines+=['','# ルール作成パラメータ','', f'**判定：{stage_result(s, "ResultFirewallPolicyCheck", "check_firewall_policy")}**', '']+table(('パラメータ','設定値'), [(k, ','.join(map(str,v)) or 'なし' if isinstance(v,list) else v) for k,v in fields])
    if r.get('request_type') != '新規':
        before=s.get('rule_parameters_before') or {}; after=s.get('rule_parameters_after') or {}
        labels={'source_ip':'送信元IP','destination_ip':'宛先IP','destination_fqdn':'宛先FQDN','protocol_net':'ネットワークプロトコル','port_net':'ポート','protocol_app':'アプリケーションプロトコル'}
        fmt=lambda v: ','.join(map(str,v)) or 'なし' if isinstance(v,list) else '判定不可'
        lines+=['','## 変更前・変更後のパラメータ','']+table(('パラメータ','変更前','変更後'),[(label,fmt(before.get(k)),fmt(after.get(k))) for k,label in labels.items()])
    if s.get('policy_target_provisional'): lines+=['','※ 格納先は暫定候補です。制限通信の確認後に確定してください。']
    if s.get('ResultFirewallPolicyCheck') in ('NG','COLLECTION_CHECK') and s.get('firewall_guidance_reason'): lines+=['','※ '+display(s['firewall_guidance_reason'])]
    lines+=['','※ 承認・確認完了までルール投入不可。']
    return '\n'.join(lines)+'\n'

def main():
    summary=render(json.loads(Path('approval-state.json').read_text(encoding='utf-8')))
    print(summary)
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'],'a',encoding='utf-8') as f: f.write(summary)

if __name__=='__main__': main()
