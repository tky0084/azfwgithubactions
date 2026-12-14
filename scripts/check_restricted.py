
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
