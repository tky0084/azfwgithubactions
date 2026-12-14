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
