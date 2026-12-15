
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

def finalize(s, r):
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
    if r['request_type'] != '新規' and (policy_id.casefold(), collection_name.casefold()) != (s.get('original_policy_id','').casefold(), s.get('original_collection_name','').casefold()):
        collection_check(s, '変更後の格納先が既存ルールと異なるため、移行方法を確認してください'); return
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

PARAMS = ('source_ip','destination_ip','destination_fqdn','protocol_net','port_net','protocol_app')

def lookup(s, r):
    from check_rbac import subscription_environment
    s['rule_parameters_ready'] = False
    s['original_request'] = json.loads(json.dumps(r))
    if r.get('request_type') not in ('新規','追加・変更','追加','変更'):
        hearing(s,'未対応の申請種別'); return
    sid = subscription(r['source_subscription_name'])
    env = subscription_environment(sid)
    s.update(source_subscription_id=sid, sourceSubEnv=env)
    if r['request_type'] == '新規':
        s.update(rule_parameters_before=None, rule_parameters_after={k:r.get(k,[]) for k in PARAMS}, rule_parameters_ready=True)
        return
    name = r.get('target_rule_name'); typ = RULE_TYPES.get(r.get('rule_type'))
    if not name or not typ:
        hearing(s,'変更対象ルール名または種別が未確定'); return
    hits=[]
    for role, pid in FIREWALL_POLICIES[env].items():
        names = {'rg-'+r['source_subscription_name']} if role=='child' else {'rc-allow-allremote-exemption','rc-allow-protect-exemption'}
        parts=pid.strip('/').split('/')
        groups=az('network','firewall','policy','rule-collection-group','list','--subscription',parts[1],'--resource-group',parts[3],'--policy-name',parts[-1])
        for g in groups:
            for c in g['ruleCollections']:
                if c['name'].casefold() not in {n.casefold() for n in names}: continue
                for rule in c['rules']:
                    if rule['name'].casefold()==name.casefold() and rule.get('ruleType')==typ: hits.append((pid,g,c,rule))
    if len(hits)!=1:
        hearing(s,'変更対象ルールを一意に特定できません: '+str(len(hits))); return
    pid,g,c,rule=hits[0]
    s.update(original_policy_id=pid,original_collection_name=c['name'],original_group_name=g['name'],original_rule=rule)
    if c.get('action',{}).get('type')!='Allow' or any(rule.get(k) for k in ('sourceIpGroups','destinationIpGroups','targetUrls','fqdnTags','webCategories','destinationFqdnTags','terminateTLS','httpHeadersToInsert')):
        hearing(s,'既存ルールに未対応の設定が含まれるため自動精査不可'); return
    before={k:[] for k in PARAMS}
    before['source_ip']=rule.get('sourceAddresses',[])
    if typ=='NetworkRule':
        before.update(destination_ip=rule.get('destinationAddresses',[]),destination_fqdn=rule.get('destinationFqdns',[]),protocol_net=rule.get('ipProtocols',[]),port_net=rule.get('destinationPorts',[]))
    else:
        before.update(destination_fqdn=rule.get('targetFqdns',[]),protocol_app=[str(x['protocolType'])+':'+str(x['port']) for x in rule.get('protocols',[])])
    if before['destination_ip'] and before['destination_fqdn']:
        hearing(s,'IPv4とFQDNの混在ルールは自動精査対象外'); return
    after={k:list(v) for k,v in before.items()}
    # 既存値を維持し、申請値を重複なしで追加する。
    for k in PARAMS:
        incoming = r.get(k)
        if isinstance(incoming, str) and not incoming.strip(): continue
        if incoming: after[k] = list(dict.fromkeys(after[k] + values(incoming)))
    kind=r.get('destination_type') or ('FQDN' if before['destination_fqdn'] else 'IPv4')
    if typ=='ApplicationRule': kind='FQDN'
    # 宛先種別の変更で既存値を削除しない。混在は自動精査対象外。
    s.update(rule_parameters_before=before,rule_parameters_after=after)
    if after['destination_ip'] and after['destination_fqdn']:
        hearing(s,'追加後にIPv4とFQDNが混在するため自動精査不可'); return
    if (kind=='FQDN' and (not after['destination_fqdn'] or after['destination_ip'])) or (kind=='IPv4' and (not after['destination_ip'] or after['destination_fqdn'])):
        hearing(s,'変更後の宛先種別とパラメータが不一致'); return
    s.update(rule_parameters_before=before,rule_parameters_after=after,rule_parameters_ready=True)
    r.update(after,destination_type=kind)

def run(s,r):
    if '--lookup' in sys.argv: lookup(s,r)
    elif s.get('rule_parameters_ready'): finalize(s,r)
    else: hearing(s,'変更後パラメータ未確定のため格納先確認不可')

if __name__=='__main__':
    stage(run,allowed_decisions=('NORMAL_APPROVAL','ESCALATE','HEARING','ERROR','CONTINUE','COLLECTION_CHECK'),preserve_decision=True,result_key='ResultFirewallPolicyCheck')
