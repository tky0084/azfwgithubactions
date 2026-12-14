
"""制限通信：
6項目を確認し、通常承認またはエスカレーションを判定する。
Firewall Policyの投入先候補を判定する。

状態ファイル: approval-state.json（リポジトリルート）
"""

from common import *
import ipaddress
import re


def run(s, r):
    """申請情報と前段の確認結果から制限通信を判定する。"""

    log_inputs('request', {
        k: r.get(k)
        for k in (
            'jira_issue_key',
            'security_checklist_status',
            'cross_environment_communication',
            'destination_system_type',
            'destination_platform',
            'subnet_name_cmac_gmac',
            'protect_subnet_communication',
            'minimum_scope_specification',
            'source_ip',
            'destination_ip',
            'destination_fqdn',
            'port_net',
            'rule_type',
            'port_22_3339_usage'
        )
    })

    log_inputs('state', {
        k: s.get(k)
        for k in (
            'source_subnets',
            'destination_subnets',
            'ResultSystemcheck',
            'sourceSubEnv',
            'destSubEnv'
        )
    })

    results = []

    log(
        f"確認対象サブネット: "
        f"申請元={s['source_subnets']} / "
        f"対向先={s['destination_subnets']}"
    )

    def c(name, ok, detail):
        """個別判定を状態辞書と集計用リストに追記する。"""

        results.append(
            check(s, name, ok, detail if not ok else '-')
        )

    # ==============================================
    # 1. セキュリティチェックリスト
    # ==============================================

    c(
        'セキュリティチェックリスト',
        r.get('security_checklist_status') == '双方完了済み',
        '双方未完了'
    )

    # ==============================================
    # 2. 環境間通信
    # ==============================================

    answer = r.get('cross_environment_communication')
    source = s['sourceSubEnv']

    allowed = (
        'Production',
        'Sandbox',
        'Staging'
    )

    if source not in allowed:
        raise ValueError(
            f'申請元環境管理グループが未確定: {source}'
        )

    # AzureSpokeの場合は実機情報を優先する。
    if r.get('destination_system_type') == 'AzureSpoke環境':

        dest = s['destSubEnv']

        if dest not in allowed:
            raise ValueError(
                '対向先環境管理グループが未確定'
            )

        same = source == dest

        actual = (
            '同じ環境間通信'
            if same
            else '異なる環境間通信'
        )

        consistency = (
            '一致'
            if answer == actual
            else '不一致（実機優先）'
        )

        detail = (
            f'申請元: {source} / '
            f'対向先: {dest} / '
            f'実機: {actual} / '
            f'申請者回答: {answer} / '
            f'{consistency}'
        )

    # AzureSpoke以外は申請回答で判定する。
    else:

        same = answer == '同じ環境間通信'

        detail = (
            f'申請元: {source} / '
            '対向先: 実機確認対象外 / '
            f'申請者回答: {answer} / '
            '申請回答で判定'
        )

    results.append(
        check(s, '環境間通信', same, detail)
    )

    # ==============================================
    # 3. ProtectSubnet
    # ==============================================

    protect_subnets = [
        x
        for x in (
            s['source_subnets']
            + s['destination_subnets']
        )
        if x.casefold() == 'protectsubnet'
    ]

    protect = bool(protect_subnets)

    c(
        'ProtectSubnet',
        not protect,
        f'ProtectSubnetに該当: {protect_subnets}'
    )

    # ==============================================
    # 4. Private×Private / Public×Private
    # ==============================================

    private = (
        r.get('destination_system_type')
        == 'クラウド・オンプレミス環境'

        and r.get('destination_platform')
        in ('C-MAC', 'G-MAC')

        and '-pr-' in (
            r.get('subnet_name_cmac_gmac') or ''
        ).lower()
    )

    c(
        'Private×Private / Public×Private',
        (
            not protect
            and not private
            and r.get('protect_subnet_communication')
            == '双方に該当なし'
        ),
        '制限対象または申請項目未確認'
    )

    # ==============================================
    # 5. 最小範囲
    # ==============================================

    reasons = []

    if r.get('minimum_scope_specification') != '該当なし':

        reasons.append(
            '申請項目が該当なしではない'
        )

    for k in ('source_ip', 'destination_ip'):

        for x in r[k]:

            if x == '*':

                reasons.append(k + ': *')

                continue

            try:

                network = ipaddress.IPv4Network(
                    x,
                    strict=False
                )

                if network.prefixlen <= 24:

                    reasons.append(k + ': ' + x)

            except ValueError:

                reasons.append(
                    k + ': 不正なIPv4 ' + x
                )

    for k in ('destination_fqdn', 'port_net'):

        if '*' in r[k]:

            reasons.append(k + ': *')

    c(
        '最小範囲',
        not reasons,
        ' / '.join(reasons)
    )

    # ==============================================
    # 6. 22・3389番通信
    # ==============================================

    hits = set()
    invalid = []
    port_reasons = []

    if r['rule_type'] == 'ネットワークルール':

        for p in r['port_net']:

            log(f'確認対象ポート: {p}')

            # ワイルドカードの場合。
            if p == '*':

                matched = [22, 3389]

            # ポート番号の形式確認。
            elif not re.fullmatch(
                r'\d+(?:-\d+)?',
                p
            ):

                invalid.append(p)

                log(
                    f'[NG] port_net: {p}（形式不正）'
                )

                continue

            else:

                a = int(p.split('-')[0])
                b = int(p.split('-')[-1])

                # ポート番号の範囲確認。
                if not 1 <= a <= b <= 65535:

                    invalid.append(p)

                    log(
                        f'[NG] port_net: {p}（範囲不正）'
                    )

                    continue

                matched = [
                    x
                    for x in (22, 3389)
                    if a <= x <= b
                ]

            hits.update(matched)

            if matched:

                reason = (
                    f'{p}（制限対象: '
                    f'{", ".join(map(str, matched))}番）'
                )

                port_reasons.append(reason)

                log(f'[NG] port_net: {reason}')

            else:

                log(f'[OK] port_net: {p}')

        if not r['port_net']:

            invalid.append('未入力')

        answer = r.get('port_22_3339_usage')

        detail = [
            f'NG入力値: {"、".join(port_reasons) or "なし"}',
            f'不正入力: {"、".join(invalid) or "なし"}',
            f'申請者の利用要否回答: {answer}'
        ]

        if answer != '不要':

            detail.append(
                'NG入力値 (port_22_3339_usage): '
                + str(answer)
                + '（期待値: 不要）'
            )

        c(
            '22・3389番通信',
            (
                not hits
                and not invalid
                and answer == '不要'
            ),
            ' / '.join(detail)
        )

    else:

        c('22・3389番通信', True, '')

    # ==============================================
    # 7. 制限通信の総合判定
    # ==============================================

    all_ok = all(results)

    s['decision'] = (
        'NORMAL_APPROVAL'
        if all_ok
        else 'ESCALATE'
    )

    # 制限通信の判定結果を保存する。
    s['restricted_decision'] = s['decision']
    s['restricted_ports'] = sorted(hits)
    s['restricted_port_inputs'] = port_reasons
    s['invalid_port_inputs'] = invalid
    s['protect_subnet_detected'] = protect
    s['protect_subnet_names'] = sorted(
        set(protect_subnets)
    )

    # ==============================================
    # 8. Firewall Policy投入先候補
    # ==============================================

    source_env = s['sourceSubEnv']

    # 開発環境は常に子ポリシー。
    if source_env == 'Sandbox':

        s['policy_target'] = 'CHILD'

        s['policy_target_reason'] = (
            '開発環境のため子ポリシーを使用'
        )

    # 本番・ステージングの制限ポート通信。
    elif hits.intersection({22, 3389}):

        s['policy_target'] = 'PARENT'

        s['policy_target_reason'] = (
            f'制限ポート検出: {sorted(hits)}'
        )

        if protect:

            s['policy_target_reason'] += (
                ' / ProtectSubnetにも該当'
            )

    # ProtectSubnetのみの場合。
    elif protect:

        s['policy_target'] = 'PARENT'

        s['policy_target_reason'] = (
            'ProtectSubnet通信を検出'
        )

    # その他の通信。
    else:

        s['policy_target'] = 'CHILD'

        s['policy_target_reason'] = (
            '親ポリシー対象の制限通信なし'
        )

    # ==============================================
    # 9. エスカレーションメッセージ
    # ==============================================

    if not all_ok:

        s['escalation_message'] = (
            'セキュリティ部門へ確認依頼: '
            + r['jira_issue_key']
            + '\n'
            + '\n'.join(
                x['item'] + ': ' + x['detail']
                for x in s['checks']
                if x['result'] == 'NG'
            )
            + '\n承認後の投入先候補: '
            + s['policy_target']
        )

    else:

        s.pop('escalation_message', None)

    # ==============================================
    # 10. 判定結果出力
    # ==============================================

    log_inputs('restricted_result', {
        k: s.get(k)
        for k in (
            'restricted_decision',
            'restricted_ports',
            'restricted_port_inputs',
            'invalid_port_inputs',
            'protect_subnet_detected',
            'protect_subnet_names',
            'policy_target',
            'policy_target_reason',
            'decision'
        )
    })


if __name__ == '__main__':
    stage(run)
