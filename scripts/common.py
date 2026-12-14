
"""共通処理：Azure CLI、入力配列化、判定結果と状態ファイルの管理。
状態ファイル: approval-state.json（リポジトリルート）
"""

import json, os, subprocess, sys
from pathlib import Path

STATE = Path('approval-state.json')


def log(message):
    """改行をエスケープし、外部入力をログ命令として解釈させない。"""
    print(
        '[INFO] ' + str(message)
        .replace('\r', '\\r')
        .replace('\n', '\\n'),
        flush=True
    )


def log_inputs(label, data):
    """入力値をキー単位でJSON表示する。認証情報は表示しない。"""
    for key, value in data.items():
        log(
            f'[INPUT] {label}.{key} = '
            f'{json.dumps(value, ensure_ascii=False)}'
        )


def az(*args):
    """Azure CLIを実行しJSONを返す。失敗時は例外を送出する。"""

    log('Azure CLI 開始: az ' + ' '.join(args[:3]))

    log(
        '[PROCESS] Azure CLI arguments: '
        + json.dumps(list(args), ensure_ascii=False)
    )

    p = subprocess.run(
        ['az', *args, '-o', 'json', '--only-show-errors'],
        capture_output=True,
        text=True,
        timeout=180
    )

    if p.returncode:
        raise RuntimeError(
            'Azure CLI失敗: ' + ' '.join(args[:3])
        )

    result = json.loads(p.stdout)

    log('Azure CLI 成功: ' + ' '.join(args[:3]))

    return result


def values(v):
    """文字列またはリストを空白除去済みの文字列リストに変換する。"""

    if isinstance(v, str):
        v = v.split(',')

    if not isinstance(v, list) or not all(
        isinstance(x, str) and x.strip()
        for x in v
    ):
        raise ValueError(
            '配列またはカンマ区切りの入力が必要'
        )

    return [x.strip() for x in v]


def check(s, name, ok, detail=''):
    """状態辞書に判定結果を追記し、判定の真偽値を返す。"""

    s['checks'].append({
        'item': name,
        'result': 'OK' if ok else 'NG',
        'detail': detail
    })

    log(
        f"[RESULT] [{'OK' if ok else 'NG'}] "
        f"{name} | {detail or '-'}"
    )

    return ok


def stage(
    fn,
    allowed_decisions=('CONTINUE',),
    preserve_decision=False,
    result_key=None
):
    """前段の判定を確認して処理関数を実行し、状態を保存する。

    allowed_decisions:
        処理を実行できる前段の判定。

    preserve_decision:
        CONTINUE以外の既存判定を維持する。

    result_key:
        個別処理の結果を格納する状態ファイルのキー。
    """

    stage_name = Path(sys.argv[0]).stem

    # 前段が保存した状態を読み込む。
    s = json.loads(
        STATE.read_text(encoding='utf-8')
    )

    previous_decision = s['decision']

    log_inputs('state', {
        'decision': previous_decision
    })

    log(f'実行許可判定: {allowed_decisions}')

    # 実行対象外の判定の場合はスキップする。
    if previous_decision not in allowed_decisions:

        print(
            f'[{stage_name}] SKIP: {previous_decision}'
        )

        if result_key:
            s[result_key] = 'SKIP'

            STATE.write_text(
                json.dumps(s, ensure_ascii=False, indent=2),
                encoding='utf-8'
            )

        return

    print(f'[{stage_name}] START')

    start = len(s['checks'])

    try:

        fn(s, s['request'])

    except Exception as e:

        s['decision'] = 'ERROR'

        # 個別処理のエラー結果を保存する。
        if result_key:
            s[result_key] = 'ERROR'

        s['checks'].append({
            'item': stage_name,
            'result': 'ERROR',
            'detail': str(e)
        })

        log(f'[ERROR] {type(e).__name__}: {e}')

    # 既存のエスカレーション判定などを維持する。
    # ただし、システムエラーはERRORとして扱う。
    if (
        preserve_decision
        and previous_decision != 'CONTINUE'
        and s['decision'] != 'ERROR'
    ):

        if s['decision'] != previous_decision:

            log(
                f'既存判定を維持: '
                f'{s["decision"]} -> {previous_decision}'
            )

        s['decision'] = previous_decision

    # 状態ファイルの主要な出力項目をログに表示する。
    output_keys = (
        'srcRBAC',
        'destRBAC',
        'ResultRBAC',
        'source_subnets',
        'destination_subnets',
        'sourceSubEnv',
        'destSubEnv',
        'destIPcheckResult',
        'ResultSystemcheck',
        'policy_target',
        'source_subscription_name',
        'firewall_policy_id',
        'firewall_policy_name',
        'firewall_policy_type',
        'rule_collection_group_name',
        'rule_collection_name',
        'rule_collection_status',
        'rule_collection_priority',
        'rule_collection_target_resolved',
        'ResultFirewallPolicyCheck'
    )

    for key in output_keys:

        if key in s:
            log(f'[OUTPUT] {key}: {s[key]}')

    log(f"[OUTPUT] decision: {s['decision']}")

    counts = {
        status: sum(
            x['result'] == status
            for x in s['checks'][start:]
        )
        for status in ('OK', 'NG', 'ERROR')
    }

    log(f'今回の確認件数: {counts}')

    print(f"[{stage_name}] END: {s['decision']}")

    # 状態ファイルに保存する。
    STATE.write_text(
        json.dumps(s, ensure_ascii=False, indent=2),
        encoding='utf-8'
    )


def subscription(name):
    """有効なサブスクリプション名から一意のIDを取得する。"""

    matches = [
        x['id']
        for x in az('account', 'list', '--all')
        if x['name'] == name
        and x['state'] == 'Enabled'
    ]

    if len(matches) != 1:
        raise ValueError(
            'サブスクリプションを一意に特定できません: '
            + name
        )

    return matches[0]
