from common import *
import ipaddress
import re

def run(s, r):
    if not s.get('rule_parameters_ready'):
        s['restricted_decision'] = 'SKIP'; return
    if r.get('request_type') not in ('新規','追加・変更','追加','変更'): return
    results = []
    def c(name, ok, detail=''):
        results.append(check(s, name, ok, detail))
    c('セキュリティチェックリスト', r.get('security_checklist_status') == '双方完了済み')
    env = s.get('sourceSubEnv'); dest = s.get('destSubEnv')
    allowed = ('Production','Staging','Sandbox')
    if r.get('destination_system_type') == 'AzureSpoke環境':
        same = env == dest if env in allowed and dest in allowed else None
    else:
        same = r.get('cross_environment_communication') == '同じ環境間通信' if r.get('cross_environment_communication') in ('同じ環境間通信','異なる環境間通信') else None
    c('環境間通信', same, f'{env} / {dest}')
    names = s.get('source_subnets', []) + s.get('destination_subnets', [])
    protect_names = sorted({x for x in names if x.casefold() == 'protectsubnet'})
    rows = s.get('source_ip_results', []) + s.get('destination_ip_results', [])
    complete = s.get('ResultSystemcheck') == 'OK' and bool(rows) and all(x['result'] == 'OK' for x in rows)
    protect = True if protect_names else False if complete else None
    c('ProtectSubnet', None if protect is None else not protect, ', '.join(protect_names))
    private = r.get('destination_system_type') == 'クラウド・オンプレミス環境' and r.get('destination_platform') in ('C-MAC','G-MAC') and '-pr-' in (r.get('subnet_name_cmac_gmac') or '').lower()
    restricted = protect is True or private or r.get('protect_subnet_communication') != '双方に該当なし'
    c('Private×Private / Public×Private', False if restricted else None if protect is None else True)
    reasons = []
    if r.get('minimum_scope_specification') != '該当なし': reasons.append('申請項目が該当なしではない')
    fqdn = r.get('rule_type') == 'アプリケーションルール' or r.get('destination_type') == 'FQDN'
    for k in ('source_ip',) if fqdn else ('source_ip','destination_ip'):
        for x in r.get(k, []):
            try:
                if ipaddress.IPv4Network(x, strict=False).prefixlen <= 24: reasons.append(f'{k}: {x}')
            except ValueError: reasons.append(f'{k}: {x}')
    for k in (['destination_fqdn'] if fqdn else []) + (['port_net'] if r.get('rule_type') == 'ネットワークルール' else []):
        if '*' in r.get(k, []): reasons.append(k + ': *')
    c('最小範囲', not reasons, ' / '.join(reasons))
    hits = set(); invalid = []; port_reasons = []; port_results = []
    if r.get('rule_type') == 'ネットワークルール':
        for p in r.get('port_net', []):
            matched = []; valid = True
            if p == '*': matched = [22,3389]
            elif not re.fullmatch(r'[0-9]+(?:-[0-9]+)?', p): valid = False
            else:
                try:
                    a, b = int(p.split('-')[0]), int(p.split('-')[-1])
                    valid = 1 <= a <= b <= 65535
                    if valid: matched = [x for x in (22,3389) if a <= x <= b]
                except ValueError: valid = False
            if not valid: invalid.append(p)
            hits.update(matched)
            if matched: port_reasons.append(f'{p}（制限対象: {matched}）')
            port_results.append({'port': p, 'result': 'OK' if valid and not matched else 'NG', 'restricted_ports': matched})
            log_inputs('port_result', port_results[-1])
        if not port_results: invalid.append('未入力')
        c('22・3389番通信', not hits and not invalid and r.get('port_22_3339_usage') == '不要', f'制限ポート: {sorted(hits)} / 不正入力: {invalid} / 申請回答: {r.get("port_22_3339_usage")}')
    elif r.get('rule_type') == 'アプリケーションルール': c('22・3389番通信', True, '対象外')
    else: c('22・3389番通信', None)
    s.update(port_results=port_results, restricted_ports=sorted(hits), invalid_port_inputs=invalid, restricted_port_inputs=port_reasons, protect_subnet_detected=protect, protect_subnet_names=protect_names)
    decision = 'ESCALATE' if False in results else 'HEARING' if None in results else 'NORMAL_APPROVAL'
    s['restricted_decision'] = decision
    s['restricted_hearing_required'] = None in results
    s['decision'] = 'HEARING' if None in results else decision
    if env == 'Sandbox': target, reason = 'CHILD', '開発環境のため子ポリシー'
    elif env not in allowed: target, reason = None, '環境未確定'
    elif hits: target, reason = 'PARENT', f'制限ポート検出: {sorted(hits)}'
    elif protect is True: target, reason = 'PARENT', 'ProtectSubnet通信を検出'
    elif protect is None: target, reason = 'CHILD', 'ProtectSubnet判定不可のため暫定選定'
    else: target, reason = 'CHILD', '親ポリシー対象の制限通信なし'
    s.update(policy_target=target, policy_target_reason=reason, policy_target_provisional=bool(target and env != 'Sandbox' and not hits and (protect is None or invalid)))
    if decision == 'ESCALATE':
        s['escalation_message'] = 'セキュリティ部門へ確認依頼: ' + r['jira_issue_key'] + '\n' + '\n'.join(x['item'] + ': ' + x['detail'] for x in s['checks'] if x['result'] == 'NG')

if __name__ == '__main__': stage(run, allowed_decisions=('CONTINUE','HEARING','ESCALATE','NORMAL_APPROVAL','ERROR','COLLECTION_CHECK'), preserve_decision=True)
