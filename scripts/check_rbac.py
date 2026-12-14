"""承認フェーズ：申請者と対向先承認者のRBACを確認する。NGなら差し戻す。
状態ファイル: approval-state.json（リポジトリルート）
"""

from common import *

def assigned(sid, person):
    """表示名からユーザーを一意に特定し、直接RBAC割当の有無とスコープを返す。グループ・管理グループ継承は対象外。"""
    # Jira表示名から角括弧より前の氏名を抽出する。
    name = person.split('[')[0].strip()
    # Entra IDの表示名で完全一致検索する。
    users = az('ad', 'user', 'list', '--filter', "displayName eq '" + name.replace("'", "''") + "'")
    if len(users) != 1:
        return (False, '表示名が未検出または重複')
    uid = users[0]['id']
    # サブスクリプション配下のロール割当を取得する。
    rows = az('role', 'assignment', 'list', '--subscription', sid, '--all', '--fill-principal-name', 'false')
    # ユーザーIDと割当スコープを照合する。
    hits = [x['scope'] for x in rows if x.get('principalId', '').lower() == uid.lower() and (x['scope'].lower() == ('/subscriptions/' + sid).lower() or x['scope'].lower().startswith(('/subscriptions/' + sid + '/').lower()))]
    return (bool(hits), ', '.join(hits) or '直接割当なし')

def run(s, r):
    """申請元と対向先のRBACを判定し、状態辞書を更新する。"""
    # この処理が参照する申請値と前段の判定値を表示する。
    log_inputs('request', {k: r.get(k) for k in ('reporter', 'source_subscription_name', 'destination_system_type', 'destination_subscription_name', 'destination_system_contact_person', 'destination_system_contact_email')})
    log_inputs('state', {k: s.get(k) for k in ()})
    log(f"申請元サブスクリプション: {r['source_subscription_name']}")
    sid = subscription(r['source_subscription_name'])
    s['source_subscription_id'] = sid
    ok, detail = assigned(sid, r['reporter'])
    s['srcRBAC'] = 'OK' if check(s, '申請者RBAC', ok, detail) else 'NG'
    # 対向先の種別ごとに確認方法を切り替える。
    t = r['destination_system_type']
    log(f'対向先種別: {t}')
    if t == 'インターネット':
        ok, detail = (True, '確認不要')
    elif t == 'クラウド・オンプレミス環境':
        ok = bool(r.get('destination_system_contact_person') and '@' in r.get('destination_system_contact_email', ''))
        detail = '連絡先の入力確認（本人性は未確認）'
    elif t == 'AzureSpoke環境':
        log(f"対向先サブスクリプション: {r['destination_subscription_name']}")
        s['destination_subscription_id'] = subscription(r['destination_subscription_name'])
        ok, detail = assigned(s['destination_subscription_id'], r['destination_system_contact_person'])
    else:
        raise ValueError('未定義の対向先種別')
    s['destRBAC'] = 'OK' if check(s, '対向先承認者RBAC', ok, detail) else 'NG'
    # 双方がOKの場合のみRBAC確認を通過する。
    s['ResultRBAC'] = 'OK' if s['srcRBAC'] == s['destRBAC'] == 'OK' else 'NG'
    if s['ResultRBAC'] == 'NG':
        s['decision'] = 'RETURN'
if __name__ == '__main__':
    stage(run)
