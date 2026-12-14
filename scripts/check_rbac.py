import json, os, subprocess, sys
from pathlib import Path
STATE = Path('approval-state.json')
def az(*args):
    p = subprocess.run(['az', *args, '-o', 'json', '--only-show-errors'], capture_output=True, text=True, timeout=180)
    if p.returncode: raise RuntimeError('Azure CLI失敗: ' + ' '.join(args[:3]))
    return json.loads(p.stdout)
def values(v):
    if isinstance(v, str): v = v.split(',')
    if not isinstance(v, list) or not all(isinstance(x,str) and x.strip() for x in v): raise ValueError('配列またはカンマ区切りの入力が必要')
    return [x.strip() for x in v]
def check(s, name, ok, detail=''):
    s['checks'].append({'item':name,'result':'OK' if ok else 'NG','detail':detail})
    return ok
def stage(fn):
    s=json.loads(STATE.read_text())
    if s['decision'] != 'CONTINUE': return
    try: fn(s,s['request'])
    except Exception as e:
        s['decision']='ERROR'; s['checks'].append({'item':fn.__name__,'result':'ERROR','detail':str(e)})
    STATE.write_text(json.dumps(s,ensure_ascii=False,indent=2))
def subscription(name):
    matches=[x['id'] for x in az('account','list','--all') if x['name']==name and x['state']=='Enabled']
    if len(matches)!=1: raise ValueError('サブスクリプションを一意に特定できません: '+name)
    return matches[0]
