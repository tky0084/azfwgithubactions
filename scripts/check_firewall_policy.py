
"""Firewall Policy確認・ルール作成ガイダンス生成。

・申請元環境から対象Firewall Policyを選定する。
・規則コレクションの存在を確認する。
・規則コレクションの優先度を確認する。
・新規作成時の優先度候補を算出する。
・Firewallルールの名前と存在状況を確認する。
・作業ガイダンスを生成する。

状態ファイル: approval-state.json（リポジトリルート）
"""

from common import *


# ==================================================
# 1. 環境ごとのFirewall Policy定義
# ==================================================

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


# ==================================================
# 2. 親ポリシーの規則コレクション定義
# ==================================================

PARENT_COLLECTIONS = {
    'remote': {
        'name': 'rc-allow-allremote-exemption',
        'priority': 100,
        'rule_type': 'NetworkRule',
        'action': 'Allow'
    },
    'protect': {
        'name': 'rc-allow-protect-exemption',
        'priority': 500,
        'rule_type': 'NetworkRule',
        'action': 'Allow'
    }
}


# ==================================================
# 3. 子ポリシーの優先度定義
# ==================================================

CHILD_PRIORITY_START = 100
CHILD_PRIORITY_END = 65000
CHILD_PRIORITY_STEP = 100


# ==================================================
# 4. ルール種別定義
# ==================================================

RULE_TYPES = {
    'ネットワークルール': 'NetworkRule',
    'アプリケーションルール': 'ApplicationRule'
}


# ==================================================
# 5. サブスクリプション名取得
# ==================================================

def subscription_name(sid):
    """サブスクリプションIDから名前を取得する。"""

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


# ==================================================
# 6. Firewall Policy選定
# ==================================================

def select_policy(environment, policy_target):
    """申請元環境と前段の判定からポリシーを選定する。"""

    if environment not in FIREWALL_POLICIES:

        raise ValueError(
            f'未定義の環境: {environment}'
        )

    if policy_target not in ('PARENT', 'CHILD'):

        raise ValueError(
            f'未定義のポリシー種別: {policy_target}'
        )

    if environment == 'Sandbox':

        policy_type = 'child'

    elif policy_target == 'PARENT':

        policy_type = 'parent'

    else:

        policy_type = 'child'

    policy_id = FIREWALL_POLICIES[
        environment
    ][policy_type]

    log(
        f'Firewall Policy選定: '
        f'{environment} / {policy_type}'
    )

    log(f'対象Firewall Policy ID: {policy_id}')

    return policy_type, policy_id


# ==================================================
# 7. 規則コレクション選定
# ==================================================

def select_collection(s, sub_name, rule_type):
    """規則コレクション名・優先度を判定する。"""

    policy_target = s['policy_target']

    restricted_ports = set(s['restricted_ports'])

    protect = s['protect_subnet_detected']

    # ----------------------------------------------
    # 子ポリシー
    # ----------------------------------------------

    if policy_target == 'CHILD':

        return {
            'name': f'rg-{sub_name}',
            'priority': None,
            'rule_type': rule_type,
            'action': 'Allow',
            'reason': (
                '申請元サブスクリプション単位で管理'
            ),
            'design_required': False
        }

    # ----------------------------------------------
    # 親ポリシーのアプリケーションルール
    # ----------------------------------------------

    if rule_type == 'ApplicationRule':

        return {
            'name': None,
            'priority': None,
            'rule_type': 'ApplicationRule',
            'action': 'Allow',
            'reason': (
                '親ポリシー用のアプリケーションルール'
                '専用コレクションを別途検討'
            ),
            'design_required': True
        }

    # ----------------------------------------------
    # 親ポリシーのネットワークルール
    # ----------------------------------------------

    # 22・3389番通信を優先する。
    if restricted_ports.intersection({22, 3389}):

        reason = (
            f'制限ポート検出: '
            f'{sorted(restricted_ports)}'
        )

        if protect:

            reason += ' / ProtectSubnetにも該当'

        return {
            **PARENT_COLLECTIONS['remote'],
            'reason': reason,
            'design_required': False
        }

    # ProtectSubnetのみの場合。
    if protect:

        return {
            **PARENT_COLLECTIONS['protect'],
            'reason': 'ProtectSubnet通信を検出',
            'design_required': False
        }

    raise ValueError(
        '親ポリシーの規則コレクションを選定できません'
    )


# ==================================================
# 8. Firewall Policy情報取得
# ==================================================

def get_policy(policy_id):
    """Firewall Policy情報を取得する。"""

    log(f'Firewall Policy取得開始: {policy_id}')

    policy = az(
        'network', 'firewall', 'policy', 'show',
        '--ids', policy_id
    )

    log(
        f'Firewall Policy取得完了: '
        f'{policy["name"]}'
    )

    return policy


# ==================================================
# 9. 規則コレクショングループ取得
# ==================================================

def get_collection_groups(policy_id):
    """対象ポリシーの全規則コレクショングループを取得する。"""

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

    if not isinstance(groups, list):

        raise RuntimeError(
            '規則コレクショングループ取得結果が不正'
        )

    for group in groups:

        if not isinstance(
            group.get('ruleCollections'),
            list
        ):

            raise RuntimeError(
                '規則コレクション情報未取得: '
                + group.get('name', '不明')
            )

    log(
        f'規則コレクショングループ取得件数: '
        f'{len(groups)}'
    )

    return groups


# ==================================================
# 10. 規則コレクション検索
# ==================================================

def find_collection(groups, collection_name):
    """全グループから指定名のコレクションを検索する。"""

    matches = []

    for group in groups:

        log(
            f'規則コレクショングループ確認: '
            f'{group["name"]}'
        )

        for collection in group['ruleCollections']:

            log(
                f'規則コレクション確認: '
                f'{collection["name"]}'
            )

            if (
                collection['name'].casefold()
                != collection_name.casefold()
            ):

                continue

            matches.append({
                'group': group,
                'collection': collection
            })

    log(
        f'対象規則コレクション検出件数: '
        f'{len(matches)}'
    )

    return matches


# ==================================================
# 11. 使用済み優先度取得
# ==================================================

def get_used_priorities(group):
    """グループ内の全コレクションの優先度を取得する。"""

    return {
        int(collection['priority'])
        for collection in group['ruleCollections']
    }


# ==================================================
# 12. 子ポリシー優先度候補の選定
# ==================================================

def select_priority(group):
    """100から100刻みで未使用の最小優先度を返す。"""

    used = get_used_priorities(group)

    for priority in range(
        CHILD_PRIORITY_START,
        CHILD_PRIORITY_END + 1,
        CHILD_PRIORITY_STEP
    ):

        if priority not in used:

            return priority

    # 空きがない場合。
    return None


# ==================================================
# 13. 新規作成時のグループ・優先度候補
# ==================================================

def build_group_candidates(groups, fixed_priority):
    """各グループの優先度候補を生成する。"""

    candidates = []

    for group in groups:

        used = get_used_priorities(group)

        # 子ポリシーの場合。
        if fixed_priority is None:

            priority = select_priority(group)

            available = priority is not None

            reason = (
                '100刻みの未使用優先度'
                if available
                else '空き優先度なし'
            )

        # 親ポリシーの場合。
        else:

            priority = fixed_priority

            available = priority not in used

            reason = (
                '固定優先度が未使用'
                if available
                else '固定優先度が使用済み'
            )

        occupied = [
            collection['name']
            for collection in group['ruleCollections']
            if int(collection['priority']) == priority
        ]

        candidate = {
            'group_name': group['name'],
            'group_id': group['id'],
            'group_priority': group.get('priority'),
            'used_priorities': sorted(used),
            'candidate_priority': priority,
            'available': available,
            'occupied_collections': occupied,
            'reason': reason
        }

        candidates.append(candidate)

        log_inputs('priority_candidate', candidate)

    return candidates


# ==================================================
# 14. ルール名選定
# ==================================================

def select_rule_name(r):
    """申請種別に応じて対象ルール名を取得する。"""

    if r['request_type'] == '新規':

        field = 'new_rule_no'

    else:

        field = 'target_rule_name'

    name = r.get(field)

    if not isinstance(name, str) or not name.strip():

        raise ValueError(
            f'対象ルール名が未入力: {field}'
        )

    return name.strip(), field


# ==================================================
# 15. 既存ルール検索
# ==================================================

def find_rule(collection, rule_name):
    """規則コレクション内から対象ルールを検索する。"""

    rules = collection.get('rules')

    if not isinstance(rules, list):

        raise RuntimeError(
            '既存ルール情報を取得できません'
        )

    return [
        rule
        for rule in rules
        if rule['name'].casefold()
        == rule_name.casefold()
    ]


# ==================================================
# 16. ヒアリング判定
# ==================================================

def hearing(s, item, detail):
    """ヒアリングが必要な理由を記録する。"""

    check(s, item, False, detail)

    s['ResultFirewallPolicyCheck'] = 'NG'

    s['rule_collection_target_resolved'] = False

    s['firewall_operation'] = 'ヒアリングが必要'

    s['firewall_guidance_reason'] = detail

    s['decision'] = 'HEARING'


# ==================================================
# 17. グループ情報保存
# ==================================================

def save_group(s, group):
    """グループ情報を状態ファイルに保存する。"""

    s['rule_collection_group_name'] = group['name']

    s['rule_collection_group_id'] = group['id']

    s['rule_collection_group_priority'] = (
        group.get('priority')
    )


# ==================================================
# 18. 既存コレクションの整合性確認
# ==================================================

def validate_collection(
    collection,
    expected_rule_type,
    expected_action,
    fixed_priority
):
    """既存コレクションが指定条件を満たすか確認する。"""

    reasons = []

    collection_type = collection.get(
        'ruleCollectionType'
    )

    if (
        collection_type
        != 'FirewallPolicyFilterRuleCollection'
    ):

        reasons.append(
            f'規則コレクション種別不一致: '
            f'{collection_type}'
        )

    action = (
        collection.get('action') or {}
    ).get('type')

    if action != expected_action:

        reasons.append(
            f'アクション不一致: '
            f'実機={action} / '
            f'期待値={expected_action}'
        )

    actual_priority = int(
        collection['priority']
    )

    # 親ポリシーの固定優先度を確認する。
    if (
        fixed_priority is not None
        and actual_priority != fixed_priority
    ):

        reasons.append(
            f'優先度不一致: '
            f'実機={actual_priority} / '
            f'期待値={fixed_priority}'
        )

    rules = collection.get('rules')

    if not isinstance(rules, list):

        raise RuntimeError(
            '既存ルール情報を取得できません'
        )

    actual_rule_types = {
        rule.get('ruleType')
        for rule in rules
    }

    if any(
        rule_type != expected_rule_type
        for rule_type in actual_rule_types
    ):

        reasons.append(
            f'ルール種別不一致: '
            f'実機={actual_rule_types} / '
            f'期待値={expected_rule_type}'
        )

    return reasons


# ==================================================
# 19. メイン処理
# ==================================================

def run(s, r):
    """Firewall Policy確認と作業ガイダンス生成。"""

    log_inputs('request', {
        k: r.get(k)
        for k in (
            'jira_issue_key',
            'request_type',
            'traffic_derection',
            'rule_type',
            'new_rule_no',
            'target_rule_name',
            'private_or_public'
        )
    })

    log_inputs('state', {
        k: s.get(k)
        for k in (
            'source_subscription_id',
            'sourceSubEnv',
            'restricted_ports',
            'protect_subnet_detected',
            'policy_target',
            'decision'
        )
    })

    # ----------------------------------------------
    # 対象申請の確認
    # ----------------------------------------------

    request_type = r['request_type']

    if request_type not in (
        '新規',
        '追加・変更',
        '追加',
        '変更'
    ):

        s['ResultFirewallPolicyCheck'] = 'SKIP'

        return

    # ----------------------------------------------
    # 結果の初期化
    # ----------------------------------------------

    s['restricted_decision'] = s['decision']

    s.update({
        'ResultFirewallPolicyCheck': 'NG',
        'rule_collection_target_resolved': False,
        'firewall_policy_id': None,
        'firewall_policy_name': None,
        'firewall_policy_type': None,
        'rule_collection_name': None,
        'rule_collection_status': '未確認',
        'rule_collection_group_name': None,
        'rule_collection_group_id': None,
        'rule_collection_group_priority': None,
        'rule_collection_group_count': None,
        'rule_collection_group_candidates': [],
        'rule_collection_priority_candidates': [],
        'rule_collection_priority': None,
        'rule_collection_expected_priority': None,
        'rule_collection_priority_reason': None,
        'rule_collection_selection_reason': None,
        'rule_collection_used_priorities': [],
        'rule_collection_type': None,
        'rule_collection_action': None,
        'rule_collection_rule_count': None,
        'firewall_rule_name': None,
        'firewall_rule_name_source': None,
        'firewall_rule_type': None,
        'firewall_rule_type_label': None,
        'firewall_rule_status': '未確認',
        'firewall_operation': '未確定',
        'firewall_guidance_reason': None,
        'firewall_design_required': False
    })

    # 承認条件は後続処理がNGでも保持する。
    if s['restricted_decision'] == 'ESCALATE':

        s['firewall_approval_requirement'] = (
            'セキュリティ部門の承認後に作業'
        )

    else:

        s['firewall_approval_requirement'] = (
            '通常承認フロー完了後に作業'
        )

    # ----------------------------------------------
    # 申請元情報確認
    # ----------------------------------------------

    sid = s.get('source_subscription_id')

    environment = s.get('sourceSubEnv')

    policy_target = s.get('policy_target')

    if not sid:

        hearing(
            s,
            '申請元サブスクリプション',
            'サブスクリプションID未取得'
        )

        return

    if environment not in FIREWALL_POLICIES:

        hearing(
            s,
            'Firewall Policy対象環境',
            f'未定義の環境: {environment}'
        )

        return

    if (
        'restricted_ports' not in s
        or 'protect_subnet_detected' not in s
    ):

        hearing(
            s,
            '制限通信判定情報',
            '前段の制限通信判定結果が未取得'
        )

        return

    sub_name = subscription_name(sid)

    s['source_subscription_name'] = sub_name

    # ----------------------------------------------
    # ルール種別・ルール名確認
    # ----------------------------------------------

    rule_type = RULE_TYPES.get(
        r.get('rule_type')
    )

    if not rule_type:

        hearing(
            s,
            'ルール種別',
            f'未定義のルール種別: {r.get("rule_type")}'
        )

        return

    try:

        rule_name, name_source = select_rule_name(r)

    except ValueError as e:

        hearing(s, 'ルール名', str(e))

        return

    s['firewall_rule_name'] = rule_name

    s['firewall_rule_name_source'] = name_source

    s['firewall_rule_type'] = rule_type

    s['firewall_rule_type_label'] = r['rule_type']

    # ----------------------------------------------
    # Firewall Policy選定
    # ----------------------------------------------

    policy_type, policy_id = select_policy(
        environment,
        policy_target
    )

    policy_type_label = (
        '親ポリシー'
        if policy_type == 'parent'
        else '子ポリシー'
    )

    s['policy_target'] = policy_type.upper()

    s['firewall_policy_id'] = policy_id

    s['firewall_policy_type'] = policy_type_label

    # ----------------------------------------------
    # Firewall Policy情報取得
    # ----------------------------------------------

    policy = get_policy(policy_id)

    s['firewall_policy_id'] = policy['id']

    s['firewall_policy_name'] = policy['name']

    check(
        s,
        'Firewall Policy',
        True,
        (
            f'{environment} / '
            f'{policy_type_label} / '
            f'{policy["name"]}'
        )
    )

    # ----------------------------------------------
    # 規則コレクション選定
    # ----------------------------------------------

    target = select_collection(
        s,
        sub_name,
        rule_type
    )

    collection_name = target['name']

    fixed_priority = target['priority']

    expected_rule_type = target['rule_type']

    expected_action = target['action']

    s['rule_collection_name'] = collection_name

    s['rule_collection_expected_priority'] = (
        fixed_priority
    )

    s['rule_collection_expected_rule_type'] = (
        expected_rule_type
    )

    s['rule_collection_selection_reason'] = (
        target['reason']
    )

    s['rule_collection_action'] = expected_action

    s['rule_collection_type'] = (
        'FirewallPolicyFilterRuleCollection'
    )

    log_inputs('collection_target', target)

    # ----------------------------------------------
    # 規則コレクショングループ一覧取得
    # ----------------------------------------------

    groups = get_collection_groups(policy_id)

    s['rule_collection_group_count'] = len(groups)

    s['rule_collection_group_candidates'] = [
        group['name']
        for group in groups
    ]

    # ----------------------------------------------
    # 親ポリシーのアプリケーションルール
    # ----------------------------------------------

    if target['design_required']:

        s['firewall_design_required'] = True

        s['rule_collection_status'] = '設計検討'

        s['firewall_rule_status'] = '未確認'

        hearing(
            s,
            'アプリケーションルール専用コレクション',
            (
                '親ポリシー用の専用コレクションについて、'
                '名前・優先度・作成先グループを'
                '別途検討する必要があります'
            )
        )

        s['firewall_operation'] = (
            'アプリケーションルール専用コレクションの設計検討'
        )

        return

    # ----------------------------------------------
    # 対象規則コレクション検索
    # ----------------------------------------------

    matches = find_collection(
        groups,
        collection_name
    )

    # ==============================================
    # A. 同名コレクションが複数存在
    # ==============================================

    if len(matches) > 1:

        s['rule_collection_status'] = '複数存在'

        group_names = [
            match['group']['name']
            for match in matches
        ]

        hearing(
            s,
            '規則コレクション',
            (
                f'{collection_name} / '
                f'複数存在: {group_names}'
            )
        )

        return

    # ==============================================
    # B. コレクションが存在しない場合
    # ==============================================

    if not matches:

        s['rule_collection_status'] = '新規作成'

        s['rule_collection_rule_count'] = 0

        s['firewall_rule_status'] = '未作成'

        # 親ポリシーの場合は固定優先度を候補として保持。
        if fixed_priority is not None:

            s['rule_collection_priority_reason'] = (
                f'親ポリシーの固定優先度: {fixed_priority}'
                ' / 作成先グループ未確定'
            )

        else:

            s['rule_collection_priority_reason'] = (
                '100から100刻みで空き優先度を検索'
                ' / 作成先グループ未確定'
            )

        # 各グループの優先度候補を生成する。
        candidates = build_group_candidates(
            groups,
            fixed_priority
        )

        s['rule_collection_priority_candidates'] = (
            candidates
        )

        # 追加・変更対象が存在しない場合。
        if request_type != '新規':

            hearing(
                s,
                '規則コレクション',
                (
                    '追加・変更対象のコレクションが'
                    f'存在しない: {collection_name}'
                )
            )

            return

        # グループが1件の場合も自動確定しない。
        hearing(
            s,
            '規則コレクショングループ',
            (
                '規則コレクションの新規作成が必要。'
                '作成先グループをヒアリングで確定してください'
            )
        )

        s['firewall_operation'] = (
            '作成先グループ確定後、'
            '規則コレクションとルールを新規作成'
        )

        return

    # ==============================================
    # C. 既存規則コレクションの場合
    # ==============================================

    match = matches[0]

    group = match['group']

    collection = match['collection']

    save_group(s, group)

    s['rule_collection_status'] = '既存'

    s['rule_collection_name'] = collection['name']

    s['rule_collection_priority'] = int(
        collection['priority']
    )

    s['rule_collection_priority_reason'] = (
        '既存規則コレクションの優先度を使用'
    )

    s['rule_collection_type'] = collection.get(
        'ruleCollectionType'
    )

    s['rule_collection_action'] = (
        collection.get('action') or {}
    ).get('type')

    s['rule_collection_used_priorities'] = sorted(
        get_used_priorities(group)
    )

    # ----------------------------------------------
    # 既存コレクションの整合性確認
    # ----------------------------------------------

    reasons = validate_collection(
        collection,
        expected_rule_type,
        expected_action,
        fixed_priority
    )

    # 優先度重複確認。
    same_priority = [
        item['name']
        for item in group['ruleCollections']
        if int(item['priority'])
        == s['rule_collection_priority']
    ]

    if len(same_priority) > 1:

        reasons.append(
            f'優先度重複: {same_priority}'
        )

    if reasons:

        hearing(
            s,
            '既存規則コレクション整合性',
            ' / '.join(reasons)
        )

        return

    s['rule_collection_rule_count'] = len(
        collection['rules']
    )

    check(
        s,
        '規則コレクション',
        True,
        (
            f'{collection_name} / 既存 / '
            f'グループ: {group["name"]} / '
            f'優先度: {collection["priority"]}'
        )
    )

    # ----------------------------------------------
    # Firewallルールの存在確認
    # ----------------------------------------------

    rule_matches = find_rule(
        collection,
        rule_name
    )

    # 同名ルールが複数存在。
    if len(rule_matches) > 1:

        s['firewall_rule_status'] = '複数存在'

        hearing(
            s,
            'Firewallルール',
            f'同名ルールが複数存在: {rule_name}'
        )

        return

    # ルールが既存の場合。
    if len(rule_matches) == 1:

        s['firewall_rule_status'] = '既存'

        s['firewall_rule_name'] = (
            rule_matches[0]['name']
        )

        if request_type == '新規':

            hearing(
                s,
                'Firewallルール',
                (
                    '新規申請だが同名ルールが存在: '
                    f'{rule_name}'
                )
            )

            return

        s['firewall_operation'] = (
            '既存ルールの追加・変更'
        )

    # ルールが存在しない場合。
    else:

        s['firewall_rule_status'] = '未作成'

        if request_type != '新規':

            hearing(
                s,
                'Firewallルール',
                (
                    '追加・変更対象ルールが存在しない: '
                    f'{rule_name}'
                )
            )

            return

        s['firewall_operation'] = (
            '既存コレクションへのルール新規追加'
        )

    check(
        s,
        'Firewallルール',
        True,
        (
            f'{rule_name} / '
            f'{s["firewall_rule_status"]}'
        )
    )

    # ==============================================
    # 作成ガイダンス確定
    # ==============================================

    s['rule_collection_target_resolved'] = True

    s['ResultFirewallPolicyCheck'] = 'OK'

    s['firewall_guidance_reason'] = (
        'Firewall Policy・規則コレクション・'
        '優先度・対象ルール名を特定済み'
    )

    log_inputs('firewall_guidance', {
        k: s.get(k)
        for k in (
            'restricted_decision',
            'source_subscription_name',
            'sourceSubEnv',
            'policy_target',
            'policy_target_reason',
            'firewall_policy_name',
            'firewall_policy_type',
            'rule_collection_group_name',
            'rule_collection_name',
            'rule_collection_priority',
            'rule_collection_status',
            'rule_collection_target_resolved',
            'firewall_rule_name',
            'firewall_rule_type',
            'firewall_rule_status',
            'firewall_operation',
            'firewall_approval_requirement',
            'ResultFirewallPolicyCheck',
            'decision'
        )
    })


# ==================================================
# 20. 実行
# ==================================================

if __name__ == '__main__':

    stage(
        run,
        allowed_decisions=(
            'NORMAL_APPROVAL',
            'ESCALATE'
        ),
        preserve_decision=True,
        result_key='ResultFirewallPolicyCheck'
    )
