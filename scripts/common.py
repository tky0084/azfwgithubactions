import json, os, subprocess, sys
from pathlib import Path
STATE = Path('approval-state.json')

def log(message):
    print('[INFO] ' + str(message).replace('\r', '\\r').replace('\n', '\\n'), flush=True)

def log_inputs(label, data):
    for key, value in data.items():
        log(f'[INPUT] {label}.{key} = {json.dumps(value, ensure_ascii=False)}')

def az(*args):
    log('[PROCESS] Azure CLI arguments: ' + json.dumps(list(args), ensure_ascii=False))
    p = subprocess.run(['az', *args, '-o', 'json', '--only-show-errors'], capture_output=True, text=True, timeout=180)
    if p.returncode:
        raise RuntimeError('Azure CLI失敗: ' + ' '.join(args[:3]))
    return json.loads(p.stdout)

def values(v):
    if isinstance(v, str): v = v.split(',')
    if not isinstance(v, list) or not all(isinstance(x, str) and x.strip() for x in v):
        raise ValueError('配列またはカンマ区切りの入力が必要')
    return [x.strip() for x in v]

def check(s, name, ok, detail=''):
    status = '判定不可' if ok is None else 'OK' if ok else 'NG'
    s.setdefault('checks', []).append({'item': name, 'result': status, 'detail': detail})
    log(f'[RESULT] [{status}] {name} | {detail}')
    return ok

def stage(fn, allowed_decisions=('CONTINUE',), preserve_decision=False, result_key=None):
    name = Path(sys.argv[0]).stem
    s = json.loads(STATE.read_text(encoding='utf-8'))
    previous = s['decision']
    if previous not in allowed_decisions:
        log(f'[{name}] SKIP: {previous}')
        if result_key: s[result_key] = 'SKIP'
    else:
        log(f'[{name}] START: {previous}')
        try:
            fn(s, s['request'])
        except Exception as e:
            s['decision'] = 'ERROR'
            if result_key: s[result_key] = 'ERROR'
            s.setdefault('checks', []).append({'item': name, 'result': 'ERROR', 'detail': str(e)})
            log(f'[ERROR] {type(e).__name__}: {e}')
        if preserve_decision:
            rank = {'CONTINUE': 0, 'NORMAL_APPROVAL': 1, 'ESCALATE': 2, 'COLLECTION_CHECK': 3, 'HEARING': 4, 'ERROR': 5}
            if rank[previous] > rank[s['decision']]: s['decision'] = previous
    log(f'[{name}] END: {s["decision"]}')
    STATE.write_text(json.dumps(s, ensure_ascii=False, indent=2), encoding='utf-8')

def subscription(name):
    matches = [x['id'] for x in az('account', 'list', '--all') if x['name'] == name and x['state'] == 'Enabled']
    if len(matches) != 1: raise ValueError('サブスクリプションを一意に特定できません: ' + name)
    return matches[0]
