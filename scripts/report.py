"""結果出力：状態JSONを読み、Markdownの確認結果を生成する。ERROR・未完了は終了コード1。
状態ファイル: approval-state.json（リポジトリルート）
"""

from common import *
import html
print('[report] START')
s = json.loads(STATE.read_text())
log_inputs('state', {'jira_issue_key': s['request'].get('jira_issue_key'), 'decision': s['decision'], 'checks': s['checks'], 'policy_target': s.get('policy_target'), 'escalation_message': s.get('escalation_message')})

def esc(x):
    """HTMLと表の区切り文字をエスケープして表示用文字列を返す。"""
    return html.escape(str(x)).replace('|', '&#124;').replace('\n', ' ').replace('\r', ' ')
# 内部判定コードを運用担当者向けの日本語に変換する。
labels = {'RETURN': '差し戻し', 'HEARING': 'ヒアリング必要', 'ESCALATE': 'エスカレーション必要', 'NORMAL_APPROVAL': '通常承認へ', 'ERROR': '処理エラー', 'CONTINUE': '未完了'}
# Markdownの見出しと結果表を生成する。
lines = ['# Firewall申請精査: ' + esc(s['request'].get('jira_issue_key', '不明')), '', '**判定: ' + labels[s['decision']] + '**', '', '| 確認項目 | 結果 | 理由・確認内容 |', '|---|---|---|']
# 元の申請値から通信一覧を生成する。名前解決したIPは投入値に使用しない。
r = s['request']
if r:
    app = r.get('rule_type') == 'アプリケーションルール'
    fqdn = app or r.get('destination_type') == 'FQDN'
    dest_key = 'destination_fqdn' if fqdn else 'destination_ip'
    keys = ['source_ip', 'protocol_app' if app else 'protocol_net']
    if not app:
        keys.append('port_net')
    keys.append(dest_key)
    payload = {k: r.get(k, []) for k in keys}
    payload = {'rule_type': r.get('rule_type'), 'destination_type': 'FQDN' if fqdn else r.get('destination_type'), **payload}
    rows = [('ルール種別', r.get('rule_type')), ('通信方向', r.get('traffic_derection')), ('送信元IP', r.get('source_ip', [])), ('プロトコル', r.get('protocol_app' if app else 'protocol_net', []))]
    if not app:
        rows.append(('宛先ポート', r.get('port_net', [])))
    rows.append(('宛先FQDN' if fqdn else '宛先IP', r.get(dest_key, [])))
    section = ['', '## 申請通信パラメータ（精査・転記用）', '', '| 項目 | 入力値 |', '|---|---|']
    for label, value in rows:
        section.append('| ' + esc(label) + ' | ' + esc(', '.join(value) if isinstance(value, list) else value) + ' |')
    section += ['', '以下は申請値の転記用JSONです。承認済み・REST API用ペイロードではありません。', '', '```json', json.dumps(payload, ensure_ascii=False, indent=2).replace('`', r'\u0060'), '```', '', '## 確認結果', '']
    lines[4:4] = section
    Path('firewall-rule-input.json').write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
    log('[OUTPUT] firewall-rule-input.json')
# 各確認項目の結果と理由を表に追加する。
for x in s['checks']:
    lines.append('| ' + ' | '.join((esc(x[k]) for k in ('item', 'result', 'detail'))) + ' |')
# 必要に応じてエスカレーション文章を追加する。
if s.get('escalation_message'):
    lines += ['', '## エスカレーション文章', '', esc(s['escalation_message'])]
# Markdownファイルとして保存する。
report = '\n'.join(lines) + '\n'
Path('approval-report.md').write_text(report)
if os.getenv('GITHUB_STEP_SUMMARY'):
    with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as f:
        f.write(report)
# 外部入力を含む各行に固定接頭辞を付けてログへ出力する。
for line in report.splitlines():
    log(line)
log("[OUTPUT] approval-report.md")
print(f"[report] END: {s['decision']}")
# システムエラーまたは未完了の場合のみ異常終了する。
if s['decision'] in ('ERROR', 'CONTINUE'):
    sys.exit(1)
