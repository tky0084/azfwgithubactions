
"""Azure Firewall通信申請の精査結果をSummaryに出力する。

状態ファイル: approval-state.json
"""

import os
import json
import re
from pathlib import Path


STATE_FILE = Path('approval-state.json')


# ==================================================
# 表示用定義
# ==================================================

DECISIONS = {
    'NORMAL_APPROVAL': 'OK',
    'ESCALATE': 'エスカレーション必要',
    'HEARING': 'ヒアリング必要',
    'ERROR': 'ヒアリング必要（処理エラー）',
    'CONTINUE': '判定不可'
}

ENVIRONMENTS = {
    'Production': 'prod',
    'Staging': 'stg',
    'Sandbox': 'dev'
}

ENVIRONMENT_LABELS = {
    'Production': '本番',
    'Staging': '検証',
    'Sandbox': '開発'
}

RESTRICTED_CHECKS = {
    'セキュリティチェックリスト':
        'セキュリティチェックリスト',

    '異なる環境間の通信の有無':
        '環境間通信',

    'ProtectSubnetの通信':
        'ProtectSubnet',

    'Private×Private':
        'Private×Private / Public×Private',

    '最小範囲':
        '最小範囲',

    '22・3389番通信':
        '22・3389番通信'
}


# ==================================================
# 共通処理
# ==================================================

def display(value, default='判定不可'):
    """表示用の文字列に変換する。"""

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


def values(value):
    """配列またはカンマ区切りの文字列を配列化する。"""

    if isinstance(value, str):
        value = value.split(',')

    if not isinstance(value, list):
        return []

    return [
        str(x).strip()
        for x in value
        if str(x).strip()
    ]


def result(value):
    """確認結果をOK・NG・判定不可に統一する。"""

    if value in ('OK', 'NG'):
        return value

    return '判定不可'


def find_checks(s, item):
    """指定した確認項目の結果を取得する。"""

    return [
        check
        for check in s.get('checks', [])
        if check.get('item') == item
    ]


def check_result(s, item):
    """個別精査結果からOK・NGを取得する。"""

    matches = find_checks(s, item)

    if not matches:
        return '判定不可'

    return result(matches[-1].get('result'))


def field(label, value):
    """項目名と値を1行で出力する。"""

    return f'- {display(label)}：{display(value)}'


# ==================================================
# 1. 総合精査結果
# ==================================================

def report_result(s):

    decision = DECISIONS.get(
        s.get('decision'),
        '判定不可'
    )

    lines = [
        '# 総合精査結果',
        '',
        f'**判定結果：{decision}**',
        ''
    ]

    # ヒアリングとエスカレーションが両方必要な場合。
    if (
        s.get('decision') in ('HEARING', 'ERROR')
        and s.get('restricted_decision') == 'ESCALATE'
    ):

        lines.extend([
            '※ エスカレーションも必要',
            ''
        ])

    return lines


# ==================================================
# 2. 申請元情報
# ==================================================

def report_source(s):

    r = s.get('request', {})

    return [
        '# 申請元情報',
        '',
        field(
            '申請元サブスクリプション名',
            s.get('source_subscription_name')
            or r.get('source_subscription_name')
        ),
        field(
            '申請者RBAC確認結果',
            result(s.get('srcRBAC'))
        ),
        field(
            '申請元サブスクリプションの環境',
            ENVIRONMENTS.get(s.get('sourceSubEnv'))
        ),
        ''
    ]


# ==================================================
# 3. 対向先システム情報
# ==================================================

def report_destination(s):

    r = s.get('request', {})

    lines = [
        '# 対向先システム情報',
        '',
        field(
            '対向先システム区分',
            r.get('destination_system_type')
        ),
        field(
            '対向先プラットフォーム',
            r.get('destination_platform')
        )
    ]

    # AzureSpoke環境のみRBAC確認結果を表示する。
    if r.get('destination_system_type') == 'AzureSpoke環境':

        lines.append(
            field(
                '対向先サブスクリプションRBAC',
                result(s.get('destRBAC'))
            )
        )

    lines.extend([
        field(
            'プライベート・パブリック',
            r.get('private_or_public')
        ),
        ''
    ])

    return lines


# ==================================================
# IPアドレス確認結果取得
# ==================================================

def ip_result(s, label, ip):
    """IP単位のサブネット確認結果を取得する。"""

    item = f'{label} {ip}'

    matches = find_checks(s, item)

    if not matches:
        return '判定不可'

    check = matches[-1]

    status = check.get('result')
    detail = check.get('detail') or ''

    if status == 'OK':
        return detail or 'OK'

    if status == 'NG':
        return f'NG（{detail}）' if detail else 'NG'

    return '判定不可'


# ==================================================
# FQDN確認結果取得
# ==================================================

def fqdn_result(s, label, fqdn):
    """FQDN単位の名前解決結果を取得する。"""

    fqdn_label = label.replace(
        'IP範囲',
        'FQDN範囲'
    )

    matches = find_checks(
        s,
        f'{fqdn_label} {fqdn}'
    )

    if not matches:
        return '判定不可'

    results = []

    for check in matches:

        status = check.get('result')
        detail = check.get('detail') or ''

        if status == 'OK':

            # パブリック通信の名前解決省略。
            if (
                '名前解決不要' in detail
                or '名前解決省略' in detail
                or '名前解決スキップ' in detail
                or '名前解決を省略' in detail
                or '名前解決をスキップ' in detail
            ):

                results.append(
                    'パブリック通信のため名前解決不要'
                )

            # プライベート通信の名前解決結果。
            elif detail.startswith('解決IP:'):

                resolved = detail.removeprefix(
                    '解決IP:'
                ).strip()

                parts = resolved.split(' / ', 1)

                if len(parts) == 2:

                    ip, subnet = parts

                    results.append(
                        f'{subnet}（名前解決：{ip}）'
                    )

                else:

                    results.append(detail)

            else:

                results.append(detail or 'OK')

        elif status == 'NG':

            results.append(
                f'NG（{detail}）'
                if detail
                else 'NG'
            )

        else:

            results.append('判定不可')

    # 重複を除去する。
    return ' / '.join(dict.fromkeys(results))


# ==================================================
# ポート番号確認結果
# ==================================================

def port_result(s, port):
    """22・3389番通信の制限条件をポート単位で表示する。"""

    # 制限通信確認が実施されていない場合。
    if 'restricted_ports' not in s:
        return '判定不可'

    invalid = values(
        s.get('invalid_port_inputs')
    )

    if port in invalid:
        return 'NG'

    if port == '*':
        return 'NG'

    if not re.fullmatch(
        r'\d+(?:-\d+)?',
        port
    ):
        return 'NG'

    start = int(port.split('-')[0])
    end = int(port.split('-')[-1])

    if not 1 <= start <= end <= 65535:
        return 'NG'

    if any(
        start <= restricted <= end
        for restricted in (22, 3389)
    ):
        return 'NG'

    return 'OK'


# ==================================================
# 4. IPアドレス・サブネット確認結果
# ==================================================

def report_ip(s):

    r = s.get('request', {})

    direction = r.get('traffic_derection')
    rule_type = r.get('rule_type')
    destination_type = r.get('destination_type')

    # 通信方向に応じて送信元と宛先の確認結果を切り替える。
    if direction == 'アウトバウンド':

        source_label = '申請元IP範囲'
        destination_label = '対向先IP範囲'

    elif direction == 'インバウンド':

        source_label = '対向先IP範囲'
        destination_label = '申請元IP範囲'

    else:

        source_label = None
        destination_label = None

    lines = [
        '## IPアドレス・サブネット確認結果',
        ''
    ]

    # ----------------------------------------------
    # 送信元IP
    # ----------------------------------------------

    for ip in values(r.get('source_ip')):

        detail = (
            ip_result(s, source_label, ip)
            if source_label
            else '判定不可'
        )

        lines.append(
            field(f'送信元IP({ip})', detail)
        )

    # ----------------------------------------------
    # ポート番号
    # ----------------------------------------------

    if rule_type == 'ネットワークルール':

        for port in values(r.get('port_net')):

            lines.append(
                field(
                    f'ポート番号({port})',
                    port_result(s, port)
                )
            )

    # ----------------------------------------------
    # 宛先IP
    # ----------------------------------------------

    if (
        rule_type == 'ネットワークルール'
        and destination_type == 'IPv4'
    ):

        for ip in values(r.get('destination_ip')):

            detail = (
                ip_result(s, destination_label, ip)
                if destination_label
                else '判定不可'
            )

            lines.append(
                field(f'宛先IP({ip})', detail)
            )

    # ----------------------------------------------
    # 宛先FQDN
    # ----------------------------------------------

    if (
        rule_type == 'アプリケーションルール'
        or destination_type == 'FQDN'
    ):

        for fqdn in values(r.get('destination_fqdn')):

            detail = (
                fqdn_result(
                    s,
                    destination_label,
                    fqdn
                )
                if destination_label
                else '判定不可'
            )

            lines.append(
                field(f'宛先FQDN({fqdn})', detail)
            )

    lines.append('')

    return lines


# ==================================================
# 5. 制限された通信の確認
# ==================================================

def report_restricted(s):

    lines = [
        '# 制限された通信の確認',
        ''
    ]

    for label, item in RESTRICTED_CHECKS.items():

        lines.append(
            field(
                label,
                check_result(s, item)
            )
        )

    lines.append('')

    return lines


# ==================================================
# 規則コレクション新規作成の要否
# ==================================================

def collection_creation_required(s):

    status = s.get('rule_collection_status')

    if status == '既存':
        return '不要'

    if status == '新規作成':
        return '必要'

    return '判定不可'


# ==================================================
# 規則コレクション名
# ==================================================

def collection_name(s):

    name = s.get('rule_collection_name')

    if not name:
        return '未確定'

    if s.get('rule_collection_status') == '新規作成':

        return f'{name}（新規作成）'

    return name


# ==================================================
# 規則コレクション優先度
# ==================================================

def collection_priority(s):

    # 既存コレクションの優先度。
    priority = s.get('rule_collection_priority')

    if priority is not None:
        return str(priority)

    # 親ポリシーの固定優先度。
    expected = s.get(
        'rule_collection_expected_priority'
    )

    if expected is not None:
        return f'{expected}（指定値・作成先未確定）'

    # 子ポリシーの優先度候補。
    candidates = [
        x
        for x in s.get(
            'rule_collection_priority_candidates',
            []
        )
        if (
            x.get('available')
            and x.get('candidate_priority') is not None
        )
    ]

    if candidates:

        priorities = sorted({
            x['candidate_priority']
            for x in candidates
        })

        return (
            ', '.join(map(str, priorities))
            + '（候補・作成先未確定）'
        )

    return '未確定'


# ==================================================
# 6. ルール作成パラメータ
# ==================================================

def report_firewall(s):

    r = s.get('request', {})

    rule_type = r.get('rule_type')
    destination_type = r.get('destination_type')

    # 申請種別に応じてルール名を取得する。
    if r.get('request_type') == '新規':

        rule_name = r.get('new_rule_no')

    else:

        rule_name = r.get('target_rule_name')

    rule_name = (
        s.get('firewall_rule_name')
        or rule_name
    )

    # ----------------------------------------------
    # ネットワークルール
    # ----------------------------------------------

    if rule_type == 'ネットワークルール':

        ports = values(r.get('port_net'))

        protocols = values(r.get('protocol_net'))

        if destination_type == 'IPv4':

            destination_ip = values(
                r.get('destination_ip')
            )

            destination_fqdn = '対象外'

        elif destination_type == 'FQDN':

            destination_ip = '対象外'

            destination_fqdn = values(
                r.get('destination_fqdn')
            )

        else:

            destination_ip = '判定不可'
            destination_fqdn = '判定不可'

    # ----------------------------------------------
    # アプリケーションルール
    # ----------------------------------------------

    elif rule_type == 'アプリケーションルール':

        app_protocols = values(
            r.get('protocol_app')
        )

        protocols = []
        ports = []

        # HTTP:80、HTTPS:443などを分割する。
        for item in app_protocols:

            protocol, separator, port = item.partition(':')

            protocols.append(protocol)

            if separator and port:
                ports.append(port)

        protocols = list(dict.fromkeys(protocols))
        ports = list(dict.fromkeys(ports))

        destination_ip = '対象外'

        destination_fqdn = values(
            r.get('destination_fqdn')
        )

    else:

        ports = '判定不可'
        protocols = '判定不可'
        destination_ip = '判定不可'
        destination_fqdn = '判定不可'

    # ----------------------------------------------
    # Summary出力
    # ----------------------------------------------

    lines = [
        '# ルール作成パラメータ',
        '',
        field(
            '環境区分',
            ENVIRONMENT_LABELS.get(
                s.get('sourceSubEnv')
            )
        ),
        field(
            'AzureFirewallポリシー名',
            s.get('firewall_policy_name')
        ),
        field(
            'ルール区分',
            rule_type
        ),
        field(
            '新規作成の要否',
            collection_creation_required(s)
        ),
        field(
            '規則コレクション名',
            collection_name(s)
        ),
        field(
            '優先度',
            collection_priority(s)
        ),
        field(
            'Allow/Deny',
            s.get('rule_collection_action')
        ),
        field(
            'ルール名',
            rule_name
        ),
        field(
            '送信元IPアドレス',
            values(r.get('source_ip'))
        ),
        field(
            'ポート',
            ports
        ),
        field(
            'プロトコル',
            protocols
        ),
        field(
            '宛先IPアドレス',
            destination_ip
        ),
        field(
            '宛先FQDN',
            destination_fqdn
        ),
        ''
    ]

    # ヒアリングが必要な場合のみ理由を表示する。
    if s.get('decision') == 'HEARING':

        reason = s.get('firewall_guidance_reason')

        if reason:

            lines.extend([
                f'※ {display(reason)}',
                ''
            ])

    # エラーの場合は作業不可であることを表示する。
    if s.get('decision') == 'ERROR':

        lines.extend([
            '※ 処理エラーのため作業不可。実行ログを確認してください。',
            ''
        ])

    return lines


# ==================================================
# メイン処理
# ==================================================

def main():

    if not STATE_FILE.exists():

        raise FileNotFoundError(
            f'状態ファイルが存在しません: {STATE_FILE}'
        )

    with STATE_FILE.open(
        'r',
        encoding='utf-8'
    ) as f:

        s = json.load(f)

    lines = []

    lines.extend(report_result(s))
    lines.extend(report_source(s))
    lines.extend(report_destination(s))
    lines.extend(report_ip(s))
    lines.extend(report_restricted(s))
    lines.extend(report_firewall(s))

    summary = '\n'.join(lines) + '\n'

    # 標準出力。
    print(summary)

    # GitHub Actions Summary出力。
    summary_path = os.environ.get(
        'GITHUB_STEP_SUMMARY'
    )

    if summary_path:

        with open(
            summary_path,
            'a',
            encoding='utf-8'
        ) as f:

            f.write(summary)


if __name__ == '__main__':
    main()
