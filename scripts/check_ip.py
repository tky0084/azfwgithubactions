
"""IP確認：通信方向に応じて双方のVNet・サブネットを確認する。
パブリック通信の場合は名前解決を省略、またはプライベートIP範囲外であることを確認する。
NGならヒアリング。
状態ファイル: approval-state.json（リポジトリルート）
"""

from common import *
import ipaddress, re


# RFC1918で定義されたプライベートIPアドレス範囲
PRIVATE_NETWORKS = (
    ipaddress.IPv4Network('10.0.0.0/8'),
    ipaddress.IPv4Network('172.16.0.0/12'),
    ipaddress.IPv4Network('192.168.0.0/16')
)


def resolve(fqdn, sid):
    """FQDNをARGのPrivate DNS Aレコード、次にNIC情報から検索しIPv4一覧を返す。sidは現状未使用。"""
    if not re.fullmatch('[A-Za-z0-9_.-]+', fqdn):
        return []

    f = fqdn.rstrip('.')

    # Private DNSを優先し、未検出時はNICのPrivate Link情報を検索する。
    queries = [
        f"dnsresources | where type =~ 'microsoft.network/privatednszones/a' | extend zone=extract(@'/privateDnsZones/([^/]+)/',1,id) | mv-expand record=properties.aRecords | extend fqdn=strcat(name,'.',zone), ipv4Address=tostring(record.ipv4Address) | where fqdn =~ '{f}' | project ipv4Address",
        f"resources | where type =~ 'microsoft.network/networkinterfaces' | mv-expand conf=properties.ipConfigurations | mv-expand fqdn=conf.properties.privateLinkConnectionProperties.fqdns | where tostring(fqdn) =~ '{f}' | project ipv4Address=tostring(conf.properties.privateIPAddress)"
    ]

    # 検索結果の欠落を防ぐためページングが必要なら停止する。
    for q in queries:
        out = az('graph', 'query', '-q', q, '--first', '1000')

        if (
            out.get('skip_token')
            or out.get('skipToken')
            or out.get('total_records', 0) > len(out['data'])
        ):
            raise RuntimeError('ARG結果のページングが必要')

        ips = sorted({
            x['ipv4Address']
            for x in out['data']
            if x.get('ipv4Address')
        })

        if ips:
            return ips

    return []


def destination(r, sid):
    """ルール種別に応じて宛先IPv4一覧を返す。解決不能FQDNはNotfoundとして残す。"""
    if (
        r['rule_type'] == 'アプリケーションルール'
        or r.get('destination_type') == 'FQDN'
    ):
        out = []

        # 全FQDNを検索し、未解決も結果に残す。
        for f in r['destination_fqdn']:
            ips = resolve(f, sid)
            log(f'FQDN {f}: {ips or "Notfound"}')
            out.extend((f, ip) for ip in (ips or [None]))

        return out

    if r.get('destination_type') != 'IPv4':
        raise ValueError('未定義の宛先種別')

    return r['destination_ip']


def inspect_public(s, label, r):
    """パブリック通信の宛先を確認する。FQDNは名前解決不要、IPv4はプライベートIP範囲外を確認する。"""

    destination_type = r.get('destination_type')

    log(f'{label}: パブリック通信 / 宛先種別: {destination_type}')

    # FQDNの場合は名前解決を実施しない。
    if destination_type == 'FQDN':

        fqdns = r.get('destination_fqdn') or []

        if not fqdns:
            return (
                check(s, label, False, 'FQDN入力なし'),
                []
            )

        all_ok = True

        for fqdn in fqdns:

            ok = isinstance(fqdn, str) and bool(fqdn.strip())

            detail = (
                'パブリック通信のため名前解決不要'
                if ok else 'FQDN入力なし'
            )

            item = label.replace('IP範囲', 'FQDN範囲')

            all_ok &= check(
                s,
                f'{item} {fqdn}',
                ok,
                detail
            )

        return (all_ok, [])

    # IPv4の場合はプライベートIP範囲との重複を確認する。
    if destination_type == 'IPv4':

        ips = r.get('destination_ip') or []

        if not ips:
            return (
                check(s, label, False, 'IP入力なし'),
                []
            )

        all_ok = True

        for ip in ips:

            try:
                network = ipaddress.IPv4Network(
                    ip,
                    strict=False
                )

                matches = [
                    str(private_network)
                    for private_network in PRIVATE_NETWORKS
                    if network.overlaps(private_network)
                ]

                ok = not matches

                detail = (
                    'プライベートIP範囲外'
                    if ok else
                    f'プライベートIP範囲と重複: {", ".join(matches)}'
                )

            except (ValueError, TypeError):
                ok = False
                detail = '無効なIPv4アドレス'

            all_ok &= check(
                s,
                f'{label} {ip}',
                ok,
                detail
            )

        return (all_ok, [])

    raise ValueError('未定義の宛先種別')


def inspect(s, label, sid, ips):
    """指定サブスクリプションの全入力IPを確認し、全件OKかと該当サブネット名一覧を返す。"""

    # 対象サブスクリプションのVNet一覧を取得する。
    nets = az('network', 'vnet', 'list', '--subscription', sid)

    log(f'{label}: VNet取得件数 {len(nets)} / 確認IP件数 {len(ips)}')

    names = set()
    all_ok = bool(ips)

    if not ips:
        check(s, label, False, 'IP入力なし')

    # 入力IPごとにVNetとサブネットへの完全包含を確認する。
    for entry in ips:

        fqdn, ip = entry if isinstance(entry, tuple) else (None, entry)

        matches = []

        try:
            n = ipaddress.IPv4Network(ip or "Notfound", strict=False)

            for v in nets:

                if not any(
                    n.subnet_of(ipaddress.IPv4Network(p))
                    for p in v['addressSpace']['addressPrefixes']
                    if ':' not in p
                ):
                    continue

                for sub in v.get('subnets', []):

                    prefixes = (
                        sub.get('addressPrefixes')
                        or [sub.get('addressPrefix')]
                    )

                    if any(
                        p and ':' not in p
                        and n.subnet_of(ipaddress.IPv4Network(p))
                        for p in prefixes
                    ):
                        matches.append(sub['name'])

        except ValueError:
            pass

        # 該当サブネットと各IPの結果を記録する。
        names.update(matches)

        ok = bool(matches)

        detail = ', '.join(matches) or 'Notfound / サブネット範囲外'

        if fqdn is not None:
            item = label.replace('IP範囲', 'FQDN範囲') + ' ' + fqdn
            detail = f"解決IP: {ip or '未解決'} / {detail}"
        else:
            item = label + ' ' + ip

        all_ok &= check(s, item, ok, detail)

    return (all_ok, sorted(names))


def subscription_environment(sid):
    """管理グループの祖先から環境名を一意に特定する。"""

    from uuid import UUID

    sid = str(UUID(sid))

    q = f"resourcecontainers | where type =~ 'microsoft.resources/subscriptions' | where subscriptionId =~ '{sid}' | project chain=properties.managementGroupAncestorsChain"

    rows = az(
        'graph', 'query',
        '-q', q,
        '--subscriptions', sid
    )['data']

    chain = rows[0].get('chain') if len(rows) == 1 else None

    if not chain:
        raise RuntimeError(f'管理グループ祖先情報未取得: {sid}')

    log_inputs(
        'management_group',
        {'subscription_id': sid, 'ancestors': chain}
    )

    allowed = {
        x.casefold(): x
        for x in ('Production', 'Sandbox', 'Staging')
    }

    matches = {
        allowed[v.casefold()]
        for mg in chain
        for v in (mg.get('name'), mg.get('displayName'))
        if isinstance(v, str) and v.casefold() in allowed
    }

    if len(matches) != 1:
        raise RuntimeError(
            f'環境管理グループを一意に特定できません: {sid} / {sorted(matches)}'
        )

    return matches.pop()


def run(s, r):
    """通信方向と対向先種別、通信区分で分岐し、IP確認結果を状態辞書に格納する。"""

    # この処理が参照する申請値と前段の判定値を表示する。
    log_inputs('request', {
        k: r.get(k)
        for k in (
            'request_type',
            'traffic_derection',
            'rule_type',
            'destination_type',
            'source_ip',
            'destination_ip',
            'destination_fqdn',
            'protocol_net',
            'port_net',
            'protocol_app',
            'destination_system_type',
            'private_or_public',
            'destination_platform',
            'destination_environment',
            'subnet_name_cmac_gmac'
        )
    })

    log_inputs('state', {
        k: s.get(k)
        for k in (
            'source_subscription_id',
            'destination_subscription_id',
            'ResultRBAC'
        )
    })

    if r['request_type'] not in ('新規', '追加・変更', '追加', '変更'):
        s['decision'] = 'HEARING'
        return

    d = r['traffic_derection']
    t = r['destination_system_type']
    p = r.get('private_or_public')

    log(f'通信方向: {d} / 対向先種別: {t} / 通信区分: {p}')

    # AzureSpoke環境の場合は通信区分を確認する。
    if (
        t == 'AzureSpoke環境'
        and p not in ('プライベート通信', 'パブリック通信')
    ):
        raise ValueError('未定義の通信区分')

    # AzureSpoke環境のパブリック通信であるか判定する。
    is_public = (
        t == 'AzureSpoke環境'
        and p == 'パブリック通信'
    )

    sid = s['source_subscription_id']

    # 申請元の環境は対向先種別にかかわらず取得する。
    s['sourceSubEnv'] = subscription_environment(sid)

    check(
        s,
        '申請元環境管理グループ',
        True,
        s['sourceSubEnv']
    )

    if t == 'AzureSpoke環境':

        s['destSubEnv'] = subscription_environment(
            s['destination_subscription_id']
        )

        check(
            s,
            '対向先環境管理グループ',
            True,
            s['destSubEnv']
        )

    if d not in ('アウトバウンド', 'インバウンド'):
        raise ValueError('未定義の通信方向')

    if r['rule_type'] not in ('ネットワークルール', 'アプリケーションルール'):
        raise ValueError('未定義のルール種別')

    # アウトバウンドは送信元、
    # インバウンドは宛先を申請元環境として確認する。
    if d == 'インバウンド' and is_public:

        a, s['source_subnets'] = inspect_public(
            s,
            '申請元IP範囲',
            r
        )

    else:

        a, s['source_subnets'] = inspect(
            s,
            '申請元IP範囲',
            sid,
            r['source_ip']
            if d == 'アウトバウンド'
            else destination(r, sid)
        )

    s['destination_subnets'] = []

    # Spokeの場合は親管理グループと対向先IPを確認する。
    if t == 'AzureSpoke環境':

        ds = s['destination_subscription_id']

        # アウトバウンドのパブリック通信は
        # 対向先のVNet・サブネット確認を省略する。
        if d == 'アウトバウンド' and is_public:

            b, s['destination_subnets'] = inspect_public(
                s,
                '対向先IP範囲',
                r
            )

        else:

            b, s['destination_subnets'] = inspect(
                s,
                '対向先IP範囲',
                ds,
                r['source_ip']
                if d == 'インバウンド'
                else destination(r, ds)
            )

    elif t == 'インターネット':

        b = check(
            s,
            '対向先IP範囲',
            d == 'アウトバウンド',
            'NotRequired'
            if d == 'アウトバウンド'
            else 'インターネットからのインバウンド'
        )

    else:

        b = check(
            s,
            '対向先環境情報',
            bool(r.get('destination_environment'))
            and (
                r.get('destination_platform') not in ('C-MAC', 'G-MAC')
                or bool(r.get('subnet_name_cmac_gmac'))
            ),
            '申請情報のみ確認'
        )

        s['destSubEnv'] = r.get('destination_environment')

    # 双方の結果を集約し、NGならヒアリングに進む。
    s['destIPcheckResult'] = 'OK' if b else 'NG'
    s['ResultSystemcheck'] = 'OK' if a and b else 'NG'

    if not (a and b):
        s['decision'] = 'HEARING'


if __name__ == '__main__':
    stage(run)
