
"""精査結果出力：
approval-state.jsonを読み込み、
GitHub ActionsのSummaryに精査結果を出力する。
"""

import os
import json
from pathlib import Path


STATE_FILE = Path('approval-state.json')


def display(value, default='未取得'):
    """Markdownのテーブルに出力する値を整形する。"""

    if value is None or value == '':
        return default

    if isinstance(value, list):
        value = ', '.join(map(str, value)) or 'なし'

    return (
        str(value)
        .replace('&', '&amp;')
        .replace('<', '&lt;')
        .replace('>', '&gt;')
        .replace('|', '&#124;')
        .replace('\n', ' ')
        .replace('\r', ' ')
    )


def result_label(value):
    """精査結果に応じた表示形式を返す。"""

    return {
        'OK': '🟢 OK',
        'NG': '🔴 NG',
        'HEARING': '🟡 HEARING',
        'ESCALATION': '🟠 ESCALATION',
        'NotRequired': '⚪ NotRequired'
    }.get(str(value), display(value, '⚪ 未実施'))


def environment_label(value):
    """環境名を整形する。"""

    return {
        'Production': 'Production（本番）',
        'Staging': 'Staging（ステージング）',
        'Sandbox': 'Sandbox（開発）'
    }.get(value, display(value))


def table(title, rows):
    """Markdown形式のテーブルを生成する。"""

    lines = [
        f'## {title}',
        '',
        '| 項目 | 結果 |',
        '| --- | --- |'
    ]

    for label, value in rows:
        lines.append(
            f'| {display(label)} | {display(value)} |'
        )

    lines.append('')

    return lines


def report_result(s):
    """総合精査結果を出力する。"""

    return table(
        '総合精査結果',
        [
            ('最終判定', result_label(s.get('decision'))),
            ('RBAC確認', result_label(s.get('ResultRBAC'))),
            ('システム確認', result_label(s.get('ResultSystemcheck'))),
            ('対向先IP確認', result_label(s.get('destIPcheckResult'))),
            (
                'Firewall Policy確認',
                result_label(s.get('ResultFirewallPolicyCheck'))
            )
        ]
    )


def report_subscription(s):
    """申請元・対向先サブスクリプション情報を出力する。"""

    return table(
        'サブスクリプション情報',
        [
            (
                '申請元サブスクリプション名',
                s.get('source_subscription_name')
            ),
            (
                '申請元サブスクリプションID',
                s.get('source_subscription_id')
            ),
            (
                '申請元環境',
                environment_label(s.get('sourceSubEnv'))
            ),
            (
                '対向先サブスクリプションID',
                s.get('destination_subscription_id')
            ),
            (
                '対向先環境',
                environment_label(s.get('destSubEnv'))
            )
        ]
    )


def report_ip(s):
    """IPアドレス・サブネットの確認結果を出力する。"""

    return table(
        'IPアドレス・サブネット確認結果',
        [
            (
                '申請元サブネット',
                s.get('source_subnets')
            ),
            (
                '対向先サブネット',
                s.get('destination_subnets')
            ),
            (
                '対向先IP確認',
                result_label(s.get('destIPcheckResult'))
            ),
            (
                'システム確認',
                result_label(s.get('ResultSystemcheck'))
            )
        ]
    )


def report_firewall_policy(s):
    """Firewall Policyと規則コレクションの確認結果を出力する。"""

    result = s.get('ResultFirewallPolicyCheck')
    status = s.get('rule_collection_status')
    resolved = s.get('rule_collection_target_resolved')

    # 格納先の確定状況を判定する。
    if resolved is True:
        target_status = '確定'
    elif resolved is False:
        target_status = '未確定'
    else:
        target_status = '未取得'

    lines = table(
        'Firewall Policy 確認結果',
        [
            (
                '申請元サブスクリプション',
                s.get('source_subscription_name')
            ),
            (
                '申請元環境',
                environment_label(s.get('sourceSubEnv'))
            ),
            (
                'ポリシー種別',
                s.get('firewall_policy_type')
            ),
            (
                'Firewall Policy名',
                s.get('firewall_policy_name')
            ),
            (
                'Firewall Policy ID',
                s.get('firewall_policy_id')
            ),
            (
                '規則コレクショングループ名',
                s.get('rule_collection_group_name')
            ),
            (
                '規則コレクショングループID',
                s.get('rule_collection_group_id')
            ),
            (
                '規則コレクション名',
                s.get('rule_collection_name')
            ),
            (
                '規則コレクション優先度',
                s.get('rule_collection_priority')
            ),
            (
                '規則コレクション種別',
                s.get('rule_collection_type')
            ),
            (
                'アクション',
                s.get('rule_collection_action')
            ),
            (
                '既存ルール数',
                s.get('rule_collection_rule_count')
            ),
            (
                '既存・新規作成',
                status
            ),
            (
                '格納先確定状況',
                target_status
            ),
            (
                '精査結果',
                result_label(result)
            )
        ]
    )

    # 規則コレクションの確認結果に応じたメッセージ
    if result == 'NG':

        lines.append(
            '> ❌ Firewall Policyの格納先に問題があります。'
        )

    elif result == 'OK' and status == '既存':

        lines.append(
            '> ✅ 既存の規則コレクションを使用します。'
        )

    elif result == 'OK' and status == '新規作成':

        lines.append(
            '> ⚠️ 規則コレクションの新規作成が必要です。'
        )

        if not resolved:

            lines.append(
                '> 作成先の規則コレクショングループと'
                '優先度は未確定です。'
            )

    else:

        lines.append(
            '> ⚪ Firewall Policyの確認結果が取得できていません。'
        )

    lines.append('')

    return lines


def report_state(s):
    """状態ファイルの全情報を出力する。"""

    return [
        '## 状態ファイル詳細',
        '',
        '<details>',
        '<summary>approval-state.json</summary>',
        '',
        '````json',
        json.dumps(s, ensure_ascii=False, indent=2),
        '````',
        '',
        '</details>',
        ''
    ]


def main():
    """状態ファイルを読み込み、Summaryを生成する。"""

    # 状態ファイルの存在確認
    if not STATE_FILE.exists():

        raise FileNotFoundError(
            f'状態ファイルが存在しません: {STATE_FILE}'
        )

    # 状態ファイルの読み込み
    with STATE_FILE.open('r', encoding='utf-8') as f:
        s = json.load(f)

    # Summaryの生成
    lines = [
        '# Azure Firewall 通信申請 精査結果',
        ''
    ]

    lines.extend(report_result(s))
    lines.extend(report_subscription(s))
    lines.extend(report_ip(s))
    lines.extend(report_firewall_policy(s))

    # 必要に応じて状態ファイルの全情報を出力する。
    if os.environ.get('REPORT_STATE_DETAILS') == 'true':
        lines.extend(report_state(s))

    summary = '\n'.join(lines) + '\n'

    # 標準出力にも表示する。
    print(summary)

    # GitHub Actions Summaryへの出力
    summary_path = os.environ.get('GITHUB_STEP_SUMMARY')

    if summary_path:

        with open(summary_path, 'a', encoding='utf-8') as f:
            f.write(summary)

        print('GitHub Actions Summaryへの出力が完了しました。')

    else:

        print('GITHUB_STEP_SUMMARYが未設定のため標準出力のみ実施しました。')


if __name__ == '__main__':
    main()
