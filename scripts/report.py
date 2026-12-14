from common import *
import html
s=json.loads(STATE.read_text())
def esc(x): return html.escape(str(x)).replace('|','&#124;').replace('\n',' ').replace('\r',' ')
labels={'RETURN':'差し戻し','HEARING':'ヒアリング必要','ESCALATE':'エスカレーション必要','NORMAL_APPROVAL':'通常承認へ','ERROR':'処理エラー','CONTINUE':'未完了'}
lines=['# Firewall申請精査: '+esc(s['request'].get('jira_issue_key','不明')),'','**判定: '+labels[s['decision']]+'**','','| 確認項目 | 結果 | 理由・確認内容 |','|---|---|---|']
for x in s['checks']: lines.append('| '+ ' | '.join(esc(x[k]) for k in ('item','result','detail'))+' |')
if s.get('escalation_message'): lines+=['','## エスカレーション文章','',esc(s['escalation_message'])]
report='\n'.join(lines)+'\n'; Path('approval-report.md').write_text(report)
if os.getenv('GITHUB_STEP_SUMMARY'):
    with open(os.environ['GITHUB_STEP_SUMMARY'],'a') as f: f.write(report)
else: print(report)
if s['decision'] in ('ERROR','CONTINUE'): sys.exit(1)
