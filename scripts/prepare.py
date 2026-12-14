"""入力準備：REQUEST_DATAを取得し、配列化・必須確認後に状態JSONを保存する。
状態ファイル: approval-state.json（リポジトリルート）
"""

print('[prepare] START')
from common import *

REQUEST_FIELDS = ('jira_issue_key', 'reporter', 'request_type', 'traffic_derection', 'new_rule_no', 'management_no', 'initial_jira_issue_id', 'target_rule_name', 'rule_change_method', 'rule_type', 'source_ip', 'protocol_net', 'port_net', 'protocol_app', 'destination_ip', 'destination_type', 'destination_fqdn', 'purpose', 'source_subscription_name', 'destination_system_type', 'destination_platform', 'destination_environment', 'destination_subscription_name', 'destination_approver_type', 'destination_system_contact_person', 'destination_system_contact_email', 'security_checklist_status', 'cross_environment_communication', 'port_22_3339_usage', 'protect_subnet_communication', 'subnet_name_cmac_gmac', 'minimum_scope_specification')
# 初期状態：まだ判定していないためCONTINUEとする。
s = {'decision': 'CONTINUE', 'checks': [], 'request': {}}
try:
    # 環境変数のJSON文字列を辞書に変換する。
    r = json.loads(os.environ['REQUEST_DATA'])
    assert isinstance(r, dict)
    log('JSON読み込み: OK')
    # 申請仕様に定義されたキーだけを表示する（未知のキーは表示しない）。
    log_inputs('request', {k: r.get(k) for k in REQUEST_FIELDS})
    # 複数入力可能な6項目をリストに統一する。
    for k in ('source_ip', 'destination_ip', 'destination_fqdn', 'port_net', 'protocol_net', 'protocol_app'):
        r[k] = values(r[k]) if r.get(k) else []
        log(f'配列化 {k}: {r[k]}')
    # Jiraのユーザー表記から角括弧以降を除き、表示名に統一する。
    for k in ('reporter', 'destination_system_contact_person'):
        if isinstance(r.get(k), str):
            r[k] = r[k].split('[', 1)[0].strip()
            log(f'表示名正規化 {k}: {r[k]}')
    # 必須7項目の型と空欄を確認する。
    for k in ('jira_issue_key', 'reporter', 'request_type', 'traffic_derection', 'rule_type', 'source_subscription_name', 'destination_system_type'):
        if not isinstance(r.get(k), str) or not r[k].strip():
            raise ValueError('必須項目: ' + k)
        log(f'必須項目 {k}: OK')
    # 正常な申請情報を状態辞書に格納する。
    s['request'] = r
    log_inputs('normalized_request', {k: r.get(k) for k in REQUEST_FIELDS})
# 入力異常は状態に記録し、report.pyで表示できるようにする。
except Exception as e:
    log(f'[ERROR] 入力確認: {e}')
    s['decision'] = 'ERROR'
    s['checks'].append({'item': '入力確認', 'result': 'ERROR', 'detail': str(e)})
# 正常・異常にかかわらず状態を保存する。
STATE.write_text(json.dumps(s, ensure_ascii=False, indent=2))
log(f"[OUTPUT] decision: {s['decision']} ")
print(f"[prepare] END: {s['decision']}")
