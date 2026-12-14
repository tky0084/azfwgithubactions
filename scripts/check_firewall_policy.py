
"""Firewall Policy確認：
申請元環境と通信方向から対象ポリシーを特定する。
規則コレクションの存在を確認し、既存・新規作成を判定する。
状態ファイル: approval-state.json（リポジトリルート）
"""

from common import *


# 環境ごとのFirewall Policy定義

# 環境ごとのFirewall Policy定義
FIREWALL_POLICIES = {
    'Production': {
        'parent': (
            '/subscriptions/43fa8ed1-43a0-4962-ae68-07d4c730a15c'
            '/resourceGroups/rg-test-prod-spoke-01'
            '/providers/Microsoft.Network/firewallPolicies'
            '/azfwp-test-prod-default-01'
        ),
        'child': (
            '/subscriptions/43fa8ed1-43a0-4962-ae68-07d4c730a15c'
            '/resourceGroups/rg-test-prod-spoke-01'
            '/providers/Microsoft.Network/firewallPolicies'
            '/azfwp-test-prod-outbound-01'
        )
    },
    'Staging': {
        'parent': (
            '/subscriptions/c6747f3a-f7aa-46ca-afc6-28942c8df653'
            '/resourceGroups/rg-spoke-prod-test-01'
            '/providers/Microsoft.Network/firewallPolicies'
            '/azfwp-test-stg-default-01'
        ),
        'child': (
            '/subscriptions/c6747f3a-f7aa-46ca-afc6-28942c8df653'
            '/resourceGroups/rg-spoke-prod-test-01'
            '/providers/Microsoft.Network/firewallPolicies'
            '/azfwp-test-stg-outobund-01'
        )
    },
    'Sandbox': {
        'child': (
            '/subscriptions/efc2867d-163d-4456-aeb2-f665ba83e386'
            '/resourceGroups/rg-test-sand-test-01'
            '/providers/Microsoft.Network/firewallPolicies'
            '/azfwp-test-sand-outbound-01'
        )
    }
}


def subscription_name(sid):
    """サブスクリプションIDからサブスクリプション名を取得する。"""

    account = az(
        'account', 'show',
        '--subscription', sid
    )

    name = account.get('name')

    if not name:
        raise RuntimeError(
            f'サブスクリプション名未取得: {sid}'
        )

    return name


def select_policy(environment, direction):
    """申請元環境と通信方向から対象ポリシーを選定する。"""

    if environment not in FIREWALL_POLICIES:
        raise ValueError(
            f'未定義の環境: {environment}'
        )

    # インバウンドは親、アウトバウンドは子を選定する。
    if direction == 'インバウンド':
        policy_type = 'parent'

    elif direction == 'アウトバウンド':
        policy_type = 'child'

    else:
        raise ValueError(
            f'未定義の通信方向: {direction}'
        )

    policy_id = FIREWALL_POLICIES[environment][policy_type]

    return policy_type, policy_id


def get_policy(policy_id):
    """Firewall Policyの情報を取得する。"""

    return az(
        'network', 'firewall', 'policy', 'show',
        '--ids', policy_id
    )


def get_collection_groups(policy_id):
    """対象ポリシーの規則コレクショングループ一覧を取得する。"""

    parts = policy_id.strip('/').split('/')

    sid = parts[1]
    rg = parts[3]
    policy_name = parts[-1]

    groups = az(
        'network', 'firewall', 'policy',
        'rule-collection-group', 'list',
        '--subscription', sid,
        '--resource-group', rg,
        '--policy-name', policy_name
    )

    log(f'規則コレクショングループ取得件数: {len(groups)}')

    return groups


def find_collection(groups, collection_name):
    """指定された規則コレクション名を全グループから検索する。"""

    matches = []

    for group in groups:

        group_name = group['name']

        log(f'規則コレクショングループ確認: {group_name}')

        for collection in group.get('ruleCollections', []):

            log(f'規則コレクション確認: {collection["name"]}')

            if collection['name'].casefold() != collection_name.casefold():
                continue

            matches.append({
                'group_name': group_name,
                'group_id': group.get('id'),
                'collection_name': collection['name'],
                'collection_priority': collection.get('priority'),
                'collection_type': collection.get('ruleCollectionType'),
                'collection_action': (
                    collection.get('action') or {}
                ).get('type'),
                'rules': collection.get('rules', [])
            })

    return matches


def run(s, r):
    """Firewall Policyと規則コレクションの格納先を確認する。"""

    log_inputs('request', {
        k: r.get(k)
        for k in (
            'request_type',
            'traffic_derection',
            'rule_type',
            'private_or_public'
        )
    })

    log_inputs('state', {
        k: s.get(k)
        for k in (
            'source_subscription_id',
            'sourceSubEnv',
            'ResultSystemcheck',
            'decision'
        )
    })

    # 新規・追加・変更申請のみ対象とする。
    if r['request_type'] not in (
        '新規', '追加・変更', '追加', '変更'
    ):
        return

    sid = s['source_subscription_id']
    environment = s.get('sourceSubEnv')
    direction = r['traffic_derection']

    s['ResultFirewallPolicyCheck'] = 'NG'

    # 申請元環境が定義されているか確認する。
    if environment not in FIREWALL_POLICIES:

        check(
            s,
            'Firewall Policy対象環境',
            False,
            f'未定義の環境: {environment}'
        )

        s['decision'] = 'HEARING'
        return

    # 申請元サブスクリプション名を取得する。
    sub_name = subscription_name(sid)

    s['source_subscription_name'] = sub_name

    # 規則コレクション名を生成する。
    collection_name = f'rg-{sub_name}'

    s['rule_collection_name'] = collection_name

    # 対象Firewall Policyを選定する。
    policy_type, policy_id = select_policy(
        environment,
        direction
    )

    policy_type_label = (
        '親ポリシー'
        if policy_type == 'parent'
        else '子ポリシー'
    )

    # Firewall Policy情報を取得する。
    policy = get_policy(policy_id)

    s['firewall_policy_id'] = policy['id']
    s['firewall_policy_name'] = policy['name']
    s['firewall_policy_type'] = policy_type_label

    check(
        s,
        'Firewall Policy',
        True,
        f'{environment} / {policy_type_label} / {policy["name"]}'
    )

    # 規則コレクショングループ一覧を取得する。
    groups = get_collection_groups(policy_id)

    # 対象規則コレクションを検索する。
    matches = find_collection(
        groups,
        collection_name
    )

    # 規則コレクションが存在しない場合
    if not matches:

        s['rule_collection_status'] = '新規作成'
        s['rule_collection_group_name'] = None
        s['rule_collection_group_id'] = None
        s['rule_collection_priority'] = None

        check(
            s,
            '規則コレクション',
            True,
            f'{collection_name} / 新規作成が必要'
        )

        # 新規作成するグループと優先度は未確定。
        s['rule_collection_target_resolved'] = False

    # 同名の規則コレクションが複数存在する場合
    elif len(matches) > 1:

        s['rule_collection_status'] = '複数存在'
        s['rule_collection_target_resolved'] = False

        group_names = [
            m['group_name']
            for m in matches
        ]

        check(
            s,
            '規則コレクション',
            False,
            f'{collection_name} / 複数存在: {group_names}'
        )

        s['decision'] = 'HEARING'
        return

    # 規則コレクションが一意に存在する場合
    else:

        match = matches[0]

        s['rule_collection_status'] = '既存'

        s['rule_collection_group_name'] = match['group_name']
        s['rule_collection_group_id'] = match['group_id']

        s['rule_collection_name'] = match['collection_name']
        s['rule_collection_priority'] = match['collection_priority']
        s['rule_collection_type'] = match['collection_type']
        s['rule_collection_action'] = match['collection_action']

        s['rule_collection_rule_count'] = len(match['rules'])

        # Allowのフィルター規則コレクションであることを確認する。
        compatible = (
            match['collection_type'] == 'FirewallPolicyFilterRuleCollection'
            and match['collection_action'] == 'Allow'
        )

        # ネットワークルールとアプリケーションルールの
        # 混在を防止する。
        expected_rule_type = {
            'ネットワークルール': 'NetworkRule',
            'アプリケーションルール': 'ApplicationRule'
        }.get(r['rule_type'])

        compatible = (
            compatible
            and expected_rule_type is not None
            and all(
                rule.get('ruleType') == expected_rule_type
                for rule in match['rules']
            )
        )

        s['rule_collection_target_resolved'] = compatible

        check(
            s,
            '規則コレクション',
            compatible,
            (
                f'{collection_name} / 既存 / '
                f'グループ: {match["group_name"]} / '
                f'優先度: {match["collection_priority"]} / '
                f'ルール種別・アクション整合性: {compatible}'
            )
        )

        if not compatible:
            s['decision'] = 'HEARING'
            return

    # 判定結果を格納する。
    s['ResultFirewallPolicyCheck'] = 'OK'

    log_inputs('firewall_policy_result', {
        k: s.get(k)
        for k in (
            'source_subscription_name',
            'sourceSubEnv',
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
    })


if __name__ == '__main__':
    stage(run)
