"""申請元・対向先の直接RBAC割当と環境情報を独立して確認する。"""
from common import *
from uuid import UUID


def assigned(sid, person):
    name = person.split('[')[0].strip()
    users = az('ad', 'user', 'list', '--filter', "displayName eq '" + name.replace("'", "''") + "'")
    if len(users) != 1:
        return False, '表示名が未検出または重複'
    uid = users[0]['id']
    rows = az('role', 'assignment', 'list', '--subscription', sid, '--all', '--fill-principal-name', 'false')
    scope = ('/subscriptions/' + sid).lower()
    hits = [x['scope'] for x in rows if x.get('principalId', '').lower() == uid.lower() and (x['scope'].lower() == scope or x['scope'].lower().startswith(scope + '/'))]
    return bool(hits), ', '.join(hits) or '直接割当なし'


def subscription_environment(sid):
    sid = str(UUID(sid))
    q = f"resourcecontainers | where type =~ 'microsoft.resources/subscriptions' | where subscriptionId =~ '{sid}' | project chain=properties.managementGroupAncestorsChain"
    out = az('graph', 'query', '-q', q, '--first', '1000', '--subscriptions', sid)
    rows = out['data']
    if out.get('skip_token') or out.get('skipToken') or out.get('total_records', 0) > len(rows):
        raise RuntimeError('ARG結果のページングが必要')
    chain = rows[0].get('chain') if len(rows) == 1 else None
    allowed = {x.casefold(): x for x in ('Production', 'Sandbox', 'Staging')}
    matches = {allowed[v.casefold()] for mg in (chain or []) for v in (mg.get('name'), mg.get('displayName')) if isinstance(v, str) and v.casefold() in allowed}
    if len(matches) != 1:
        raise RuntimeError('環境管理グループを一意に特定できません: ' + sid)
    return matches.pop()


def inspect_subscription(s, r, side):
    source = side == 'source'
    name_key = side + '_subscription_name'
    id_key = side + '_subscription_id'
    rbac_key = 'srcRBAC' if source else 'destRBAC'
    env_key = 'sourceSubEnv' if source else 'destSubEnv'
    item = '申請者RBAC' if source else '対向先承認者RBAC'
    person_key = 'reporter' if source else 'destination_system_contact_person'
    cached_env = s.get(env_key) if source else None
    cached_sid = s.get(id_key) if source else None
    s[env_key] = None
    try:
        sid = cached_sid or subscription(r[name_key])
        s[id_key] = sid
    except Exception as e:
        s.pop(id_key, None)
        s[rbac_key] = 'ERROR'
        check(s, item, None, str(e))
        check(s, env_key, None, 'サブスクリプションID未取得')
        return 'ERROR'
    try:
        ok, detail = assigned(sid, r[person_key])
        s[rbac_key] = 'OK' if check(s, item, ok, detail) else 'NG'
    except Exception as e:
        s[rbac_key] = 'ERROR'
        check(s, item, None, str(e))
    # RBACがNGまたは取得エラーでも環境情報を確認する。
    try:
        s[env_key] = cached_env or subscription_environment(sid)
        check(s, env_key, True, s[env_key])
        return 'OK'
    except Exception as e:
        check(s, env_key, None, str(e))
        return 'ERROR'


def run(s, r):
    env_results = [inspect_subscription(s, r, 'source')]
    t = r['destination_system_type']
    if t == 'AzureSpoke環境':
        env_results.append(inspect_subscription(s, r, 'destination'))
    else:
        s['destSubEnv'] = r.get('destination_environment')
        if t == 'インターネット':
            ok, detail = True, '確認不要'
        elif t == 'クラウド・オンプレミス環境':
            ok = bool(r.get('destination_system_contact_person') and '@' in (r.get('destination_system_contact_email') or ''))
            detail = '連絡先の入力確認（本人性は未確認）'
        else:
            ok, detail = False, '未定義の対向先種別'
        s['destRBAC'] = 'OK' if check(s, '対向先承認者RBAC', ok, detail) else 'NG'
    statuses = (s['srcRBAC'], s['destRBAC'])
    s['ResultRBAC'] = 'ERROR' if 'ERROR' in statuses else 'NG' if 'NG' in statuses else 'OK'
    s['ResultEnvironmentCheck'] = 'OK' if all(x == 'OK' for x in env_results) else 'ERROR'
    if 'NG' in statuses:
        s['decision'] = 'HEARING'
    if 'ERROR' in statuses or s['ResultEnvironmentCheck'] == 'ERROR':
        s['decision'] = 'ERROR'
    log_inputs('rbac_result', {k: s.get(k) for k in ('srcRBAC', 'destRBAC', 'ResultRBAC', 'sourceSubEnv', 'destSubEnv', 'ResultEnvironmentCheck', 'decision')})


if __name__ == '__main__':
    stage(run, allowed_decisions=('CONTINUE', 'HEARING', 'ERROR', 'ESCALATE', 'NORMAL_APPROVAL', 'COLLECTION_CHECK'), preserve_decision=True, result_key='ResultRBAC')
