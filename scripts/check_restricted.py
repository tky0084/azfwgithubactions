"""制限通信：6項目を確認し、通常承認またはエスカレーションと投入先候補を判定する。
状態ファイル: approval-state.json（リポジトリルート）
"""

from common import *
import ipaddress, re

def run(s, r):
    """申請情報と前段のサブネット情報から制限通信を判定する。"""
    # この処理が参照する申請値と前段の判定値を表示する。
    log_inputs('request', {k: r.get(k) for k in ('jira_issue_key', 'security_checklist_status', 'cross_environment_communication', 'destination_system_type', 'destination_platform', 'subnet_name_cmac_gmac', 'protect_subnet_communication', 'minimum_scope_specification', 'source_ip', 'destination_ip', 'destination_fqdn', 'port_net', 'rule_type', 'port_22_3339_usage')})
    log_inputs('state', {k: s.get(k) for k in ('source_subnets', 'destination_subnets', 'ResultSystemcheck', 'sourceSubEnv', 'destSubEnv')})
    results = []
    log(f"確認対象サブネット: 申請元={s['source_subnets']} / 対向先={s['destination_subnets']}")

    def c(name, ok, detail):
        """個別判定を状態辞書と集計用リストに追記する。"""
        results.append(check(s, name, ok, detail if not ok else '-'))
    # 1. 双方のチェックリスト完了を確認する。
    c('セキュリティチェックリスト', r.get('security_checklist_status') == '双方完了済み', '双方未完了')
    # 2. AzureSpokeのみ実機環境を比較し、それ以外は申請回答で判定する。
    answer = r.get('cross_environment_communication')
    source = s['sourceSubEnv']
    if r.get('destination_system_type') == 'AzureSpoke環境':
        dest = s['destSubEnv']
        allowed = ('Production', 'Sandbox', 'Staging')
        if source not in allowed or dest not in allowed:
            raise ValueError('環境管理グループが未確定')
        same = source == dest
        actual = '同じ環境間通信' if same else '異なる環境間通信'
        consistency = '一致' if answer == actual else '不一致（実機優先）'
        detail = f'申請元: {source} / 対向先: {dest} / 実機: {actual} / 申請者回答: {answer} / {consistency}'
    else:
        same = answer == '同じ環境間通信'
        detail = f'申請元: {source} / 対向先: 実機確認対象外 / 申請者回答: {answer} / 申請回答で判定'
    # OKの場合も根拠をレポートに残す。不一致自体は追加NGにしない。
    results.append(check(s, '環境間通信', same, detail))
    # 3. 前段で取得したサブネット名からProtectSubnetを検出する。
    protect = any((x.casefold() == 'protectsubnet' for x in s['source_subnets'] + s['destination_subnets']))
    c('ProtectSubnet', not protect, 'ProtectSubnetに該当')
    # 4. C-MAC/G-MACのPrivateセグメントと申請区分を確認する。
    private = r.get('destination_system_type') == 'クラウド・オンプレミス環境' and r.get('destination_platform') in ('C-MAC', 'G-MAC') and ('-pr-' in r.get('subnet_name_cmac_gmac', '').lower())
    c('Private×Private / Public×Private', not protect and (not private) and (r.get('protect_subnet_communication') == '双方に該当なし'), '制限対象または申請項目未確認')
    # 5. 最小範囲：/24以下のプレフィックス長と単独ワイルドカードを検出する。
    reasons = []
    if r.get('minimum_scope_specification') != '該当なし':
        reasons.append('申請項目が該当なしではない')
    for k in ('source_ip', 'destination_ip'):
        for x in r[k]:
            if x == '*':
                reasons.append(k + ': *')
                continue
            try:
                if ipaddress.IPv4Network(x, strict=False).prefixlen <= 24:
                    reasons.append(k + ': ' + x)
            except ValueError:
                reasons.append(k + ': 不正なIPv4 ' + x)
    for k in ('destination_fqdn', 'port_net'):
        if '*' in r[k]:
            reasons.append(k + ': *')
    c('最小範囲', not reasons, ' / '.join(reasons))
    # 6. ネットワークルールの全ポートと範囲を検査する。
    hits = set()
    invalid = []
    port_reasons = []
    if r['rule_type'] == 'ネットワークルール':
        for p in r['port_net']:
            log(f'確認対象ポート: {p}')
            if p == '*':
                matched = [22, 3389]
            elif not re.fullmatch(r'\d+(?:-\d+)?', p):
                invalid.append(p)
                log(f'[NG] port_net: {p}（形式不正）')
                continue
            else:
                a, b = (int(p.split('-')[0]), int(p.split('-')[-1]))
                if not 1 <= a <= b <= 65535:
                    invalid.append(p)
                    log(f'[NG] port_net: {p}（範囲不正）')
                    continue
                matched = [x for x in (22, 3389) if a <= x <= b]
            hits.update(matched)
            if matched:
                reason = f'{p}（制限対象: {", ".join(map(str, matched))}番）'
                port_reasons.append(reason)
                log(f'[NG] port_net: {reason}')
            else:
                log(f'[OK] port_net: {p}')
        if not r['port_net']:
            invalid.append('未入力')
        answer = r.get('port_22_3339_usage')
        detail = [f'NG入力値: {"、".join(port_reasons) or "なし"}',
                  f'不正入力: {"、".join(invalid) or "なし"}',
                  f'申請者の利用要否回答: {answer}']
        if answer != '不要':
            detail.append('NG入力値 (port_22_3339_usage): ' + str(answer) + '（期待値: 不要）')
        c('22・3389番通信', not hits and not invalid and answer == '不要', ' / '.join(detail))
    else:
        c('22・3389番通信', True, '')

    # 全項目OKなら通常承認、それ以外はエスカレーション。
    all_ok = all(results)

    s['decision'] = (
        'NORMAL_APPROVAL' if all_ok else 'ESCALATE'
    )

    # 申請元環境から投入先ポリシー候補を判定する。
    source_env = s['sourceSubEnv']

    if source_env not in (
        'Production', 'Staging', 'Sandbox'
    ):
        raise ValueError(
            f'未定義の申請元環境: {source_env}'
        )

    # 開発環境は常に子ポリシー。
    if source_env == 'Sandbox':
        s['policy_target'] = 'CHILD'

    # ProtectSubnetまたは3389番通信は親ポリシー。
    elif protect or 3389 in hits:
        s['policy_target'] = 'PARENT'

    # 通常承認およびその他の通信は子ポリシー。
    else:
        s['policy_target'] = 'CHILD'

    log(f'申請元環境: {source_env}')
    log(f'投入先ポリシー候補: {s["policy_target"]}')
    log(f'制限通信判定: {s["decision"]}')

    # エスカレーションメッセージを生成する。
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


if __name__ == '__main__':
    stage(run)
