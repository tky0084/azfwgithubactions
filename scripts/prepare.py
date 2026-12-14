"""入力準備：REQUEST_DATAを取得し、配列化・必須確認後に状態JSONを保存する。
状態ファイル: approval-state.json（リポジトリルート）
"""

print('[prepare] START')
from common import *
# 初期状態：まだ判定していないためCONTINUEとする。
s = {'decision': 'CONTINUE', 'checks': [], 'request': {}}

try:
    # 環境変数のJSON文字列を辞書に変換する。
    r = json.loads(os.environ['REQUEST_DATA'])
    assert isinstance(r, dict)
    log('JSON読み込み: OK')
    # 複数入力可能な6項目をリストに統一する。
    for k in ('source_ip', 'destination_ip', 'destination_fqdn', 'port_net', 'protocol_net', 'protocol_app'):
        r[k] = values(r[k]) if r.get(k) else []
        log(f'配列化 {k}: {r[k]}')
    # 必須7項目の型と空欄を確認する。
    for k in ('jira_issue_key', 'reporter', 'request_type', 'traffic_derection', 'rule_type', 'source_subscription_name', 'destination_system_type'):
        if not isinstance(r.get(k), str) or not r[k].strip():
            raise ValueError('必須項目: ' + k)
        log(f'必須項目 {k}: OK')
    # 正常な申請情報を状態辞書に格納する。
    s['request'] = r
# 入力異常は状態に記録し、report.pyで表示できるようにする。
except Exception as e:
    log(f'[ERROR] 入力確認: {e}')
    s['decision'] = 'ERROR'
    s['checks'].append({'item': '入力確認', 'result': 'ERROR', 'detail': str(e)})
# 正常・異常にかかわらず状態を保存する。
STATE.write_text(json.dumps(s, ensure_ascii=False, indent=2))
print(f"[prepare] END: {s['decision']}")
