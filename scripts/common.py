"""共通処理：Azure CLI、入力配列化、判定結果と状態ファイルの管理。
状態ファイル: approval-state.json（リポジトリルート）
"""

import json, os, subprocess, sys
from pathlib import Path
STATE = Path('approval-state.json')

def log(message):
    """改行をエスケープし、外部入力をログ命令として解釈させない。"""
    print('[INFO] ' + str(message).replace('\r', '\\r').replace('\n', '\\n'), flush=True)


def log_inputs(label, data):
    """入力値をキー単位でJSON表示する。認証情報は表示しない。"""
    for key, value in data.items():
        log(f'[INPUT] {label}.{key} = {json.dumps(value, ensure_ascii=False)}')


def az(*args):
    """Azure CLIを実行しJSONを返す。失敗時は例外を送出する。"""
    # CLIの標準出力・標準エラーを取得する（タイムアウト180秒）。
    log('Azure CLI 開始: az ' + ' '.join(args[:3]))
    log('[PROCESS] Azure CLI arguments: ' + json.dumps(list(args), ensure_ascii=False))
    p = subprocess.run(['az', *args, '-o', 'json', '--only-show-errors'], capture_output=True, text=True, timeout=180)
    # 失敗時はコマンドの種類のみ記録し、機密情報の露出を抑える。
    if p.returncode:
        raise RuntimeError('Azure CLI失敗: ' + ' '.join(args[:3]))
    result = json.loads(p.stdout)
    log('Azure CLI 成功: ' + ' '.join(args[:3]))
    return result

def values(v):
    """文字列またはリストを空白除去済みの文字列リストに変換する。"""
    # カンマ区切りの場合は分割する。
    if isinstance(v, str):
        v = v.split(',')
    # 全要素が空でない文字列であることを確認する。
    if not isinstance(v, list) or not all((isinstance(x, str) and x.strip() for x in v)):
        raise ValueError('配列またはカンマ区切りの入力が必要')
    return [x.strip() for x in v]

def check(s, name, ok, detail=''):
    """状態辞書に判定結果を追記し、判定の真偽値を返す。"""
    s['checks'].append({'item': name, 'result': 'OK' if ok else 'NG', 'detail': detail})
    log(f"[RESULT] [{'OK' if ok else 'NG'}] {name} | {detail or '-'}")
    return ok

def stage(fn):
    """前段の判定を確認して処理関数を実行し、状態を保存する。"""
    # 前段が保存した状態を読み込む。
    s = json.loads(STATE.read_text())
    log_inputs('state', {'decision': s['decision']})
    # 差し戻し・エラー等の場合は後続処理を実行しない。
    if s['decision'] != 'CONTINUE':
        print(f"[{Path(sys.argv[0]).stem}] SKIP: {s['decision']}")
        return
    print(f'[{Path(sys.argv[0]).stem}] START')
    start = len(s['checks'])
    try:
        fn(s, s['request'])
    except Exception as e:
        s['decision'] = 'ERROR'
        s['checks'].append({'item': Path(sys.argv[0]).stem, 'result': 'ERROR', 'detail': str(e)})
        log(f'[ERROR] {type(e).__name__}: {e}')
    for key in ('srcRBAC', 'destRBAC', 'ResultRBAC', 'source_subnets', 'destination_subnets', 'destSubEnv', 'destIPcheckResult', 'ResultSystemcheck', 'policy_target'):
        if key in s:
            log(f'[OUTPUT] {key}: {s[key]}')
    log(f"[OUTPUT] decision: {s['decision']}")
    counts = {status: sum(x['result'] == status for x in s['checks'][start:]) for status in ('OK', 'NG', 'ERROR')}
    log(f'今回の確認件数: {counts}')
    print(f"[{Path(sys.argv[0]).stem}] END: {s['decision']}")
    STATE.write_text(json.dumps(s, ensure_ascii=False, indent=2))

def subscription(name):
    """有効なサブスクリプション名から一意のIDを取得する。"""
    matches = [x['id'] for x in az('account', 'list', '--all') if x['name'] == name and x['state'] == 'Enabled']
    if len(matches) != 1:
        raise ValueError('サブスクリプションを一意に特定できません: ' + name)
    return matches[0]
