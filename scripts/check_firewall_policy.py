
"""Firewall Policy確認：
申請元環境と通信方向から対象ポリシーを特定する。
規則コレクションの存在を確認し、既存・新規作成を判定する。
状態ファイル: approval-state.json（リポジトリルート）
"""

from common import *


# 環境ごとのFirewall Policy定義

# 環境ごとのFirewall Policy定義
FIREWALL_POLICIES = {
    'Production': {
        'parent': (
            '/subscriptions/43fa8ed1-43a0-4962-ae68-07d4c730a15c'
            '/resourceGroups/rg-test-prod-spoke-01'
            '/providers/Microsoft.Network/firewallPolicies'
            '/azfwp-test-prod-default-01'
        ),
        'child': (
            '/subscriptions/43fa8ed1-43a0-4962-ae68-07d4c730a15c'
            '/resourceGroups/rg-test-prod-spoke-01'
            '/providers/Microsoft.Network/firewallPolicies'
            '/azfwp-test-prod-outbound-01'
        )
    },
    'Staging': {
        'parent': (
            '/subscriptions/c6747f3a-f7aa-46ca-afc6-28942c8df653'
            '/resourceGroups/rg-spoke-prod-test-01'
            '/providers/Microsoft.Network/firewallPolicies'
            '/azfwp-test-stg-default-01'
        ),
        'child': (
            '/subscriptions/c6747f3a-f7aa-46ca-afc6-28942c8df653'
            '/resourceGroups/rg-spoke-prod-test-01'
            '/providers/Microsoft.Network/firewallPolicies'
            '/azfwp-test-stg-outobund-01'
        )
    },
    'Sandbox': {
        'child': (
            '/subscriptions/efc2867d-163d-4456-aeb2-f665ba83e386'
            '/resourceGroups/rg-test-sand-test-01'
            '/providers/Microsoft.Network/firewallPolicies'
            '/azfwp-test-sand-outbound-01'
        )
    }
}


RULE_TYPES = {'ネットワークルール':'NetworkRule','アプリケーションルール':'ApplicationRule'}

def hearing(s, detail):
    check(s, 'Firewall Policy格納先', False, detail)
    s.update(decision='HEARING', ResultFirewallPolicyCheck='NG', rule_collection_target_resolved=False, firewall_guidance_reason=detail)

def collection_check(s, detail):
    check(s, 'Firewall Policy格納先', False, detail)
    s.update(decision='COLLECTION_CHECK', ResultFirewallPolicyCheck='COLLECTION_CHECK',
             rule_collection_target_resolved=False, firewall_guidance_reason=detail)

def run(s, r):
    if r.get('request_type') not in ('新規','追加・変更','追加','変更'):
        s['ResultFirewallPolicyCheck']='SKIP'; return
    s.update(ResultFirewallPolicyCheck='NG', rule_collection_target_resolved=False, firewall_rule_status='未確認', rule_collection_status='未確認', rule_collection_action='Allow', rule_collection_priority_candidates=[])
    sid=s.get('source_subscription_id'); env=s.get('sourceSubEnv'); target=s.get('policy_target')
    rule_type=RULE_TYPES.get(r.get('rule_type'))
    name=r.get('new_rule_no' if r['request_type']=='新規' else 'target_rule_name')
    s['firewall_rule_name']=name
    if not sid or env not in FIREWALL_POLICIES or target not in ('PARENT','CHILD') or not rule_type:
        hearing(s,'格納先選定に必要な情報が不足'); return
    sub=az('account','show','--subscription',sid)['name']; s['source_subscription_name']=sub
    parent=target=='PARENT' and env!='Sandbox'
    policy_id=FIREWALL_POLICIES[env]['parent' if parent else 'child']
    s.update(firewall_policy_id=policy_id, firewall_policy_name=policy_id.split('/')[-1], firewall_policy_type='親ポリシー' if parent else '子ポリシー')
    fixed=None
    if not parent: collection_name='rg-'+sub
    elif rule_type=='ApplicationRule':
        s.update(firewall_design_required=True, rule_collection_status='設計検討'); hearing(s,'親ポリシー用アプリケーションルール専用コレクションの設計が必要'); return
    elif set(s.get('restricted_ports',[])) & {22,3389}: collection_name='rc-allow-allremote-exemption'; fixed=100
    elif s.get('protect_subnet_detected') is True: collection_name='rc-allow-protect-exemption'; fixed=500
    else: hearing(s,'親ポリシーの選定理由が不明'); return
    s.update(rule_collection_name=collection_name, rule_collection_expected_priority=fixed)
    policy=az('network','firewall','policy','show','--ids',policy_id)
    s.update(firewall_policy_name=policy['name'],firewall_policy_id=policy['id'])
    parts=policy_id.strip('/').split('/')
    groups=az('network','firewall','policy','rule-collection-group','list','--subscription',parts[1],'--resource-group',parts[3],'--policy-name',parts[-1])
    if not isinstance(groups,list) or any(not isinstance(g.get('ruleCollections'),list) for g in groups): raise RuntimeError('規則コレクション取得結果不正')
    matches=[(g,c) for g in groups for c in g['ruleCollections'] if c['name'].casefold()==collection_name.casefold()]
    if len(matches)>1:
        s['rule_collection_status']='複数存在'; collection_check(s,'同名規則コレクションが複数存在するため、格納先を確認してください'); return
    if not matches:
        s.update(rule_collection_status='新規作成',firewall_rule_status='対象コレクションなし')
        for g in groups:
            used={int(c['priority']) for c in g['ruleCollections']}
            candidate=fixed if fixed is not None else next((i for i in range(100,65001,100) if i not in used),None)
            s['rule_collection_priority_candidates'].append(dict(group_name=g['name'],candidate_priority=candidate,available=candidate is not None and candidate not in used,used_priorities=sorted(used)))
        collection_check(s,'対象の規則コレクションが存在しないため、作成先グループを確認してください' if r['request_type']=='新規' else '変更対象の規則コレクションが存在しないため、格納先を確認してください'); return
    g,c=matches[0]; priority=int(c['priority'])
    s.update(rule_collection_status='既存',rule_collection_name=c['name'],rule_collection_priority=priority,rule_collection_group_name=g['name'],rule_collection_group_id=g.get('id'),rule_collection_actual_action=(c.get('action') or {}).get('type'))
    rules=c.get('rules')
    if not isinstance(rules,list): raise RuntimeError('既存ルール情報未取得')
    found=[x for x in rules if isinstance(name,str) and x['name'].casefold()==name.casefold()]
    s['firewall_rule_status']='複数存在' if len(found)>1 else '既存' if found else '未作成' if name else '未確認'
    reasons=[]
    if c.get('ruleCollectionType')!='FirewallPolicyFilterRuleCollection': reasons.append('コレクション種別不一致')
    if s['rule_collection_actual_action']!='Allow': reasons.append('実機アクションがAllowではない')
    if fixed is not None and priority!=fixed: reasons.append('固定優先度不一致')
    if any(x.get('ruleType')!=rule_type for x in rules): reasons.append('ルール種別不一致')
    if sum(int(x['priority'])==priority for x in g['ruleCollections'])>1: reasons.append('優先度重複')
    if not isinstance(name,str) or not name.strip(): reasons.append('ルール名未入力')
    elif len(found)>1: reasons.append('同名ルール複数存在')
    elif r['request_type']=='新規' and found: reasons.append('新規申請だが同名ルールが存在')
    elif r['request_type']!='新規' and not found: reasons.append('変更対象ルールが存在しない')
    if s.get('policy_target_provisional'): reasons.append('ポリシー選定は暫定')
    if reasons: hearing(s,' / '.join(reasons)); return
    s.update(ResultFirewallPolicyCheck='OK',rule_collection_target_resolved=True,firewall_guidance_reason='格納先確認済み')
    check(s,'Firewall Policy格納先',True,collection_name)

if __name__=='__main__':
    stage(run,allowed_decisions=('NORMAL_APPROVAL','ESCALATE','HEARING'),preserve_decision=True,result_key='ResultFirewallPolicyCheck')
