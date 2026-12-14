
# 入力情報
```
{
    "jira_issue_key": "AZP-123",
    "reporter": "大橋 宝弥[takaya.ohashi]",
    "request_type": "新規",
    "traffic_derection": "アウトバウンド",
    "new_rule_no": "Allow_testRule01",
    "management_no": "PRA01",
    "initial_jira_issue_id": "AZP-124",
    "target_rule_name": "Allow_Rule01",
    "rule_change_method": "追加",
    "rule_type": "ネットワークルール",
    "source_ip": "10.0.0.0/28",
    "protocol_net": "TCP",
    "port_net": "22,3389,1024-65535",
    "protocol_app": "htto:80,https:443",
    "destination_ip": "10.1.0.0/24",
    "destination_type": "IPv4",
    "destination_fqdn": "test.firewall.com",
    "purpose": "テスト",
    "source_subscription_name": "subscription_dev_PHD_Hub",
    "destination_system_type": "インターネット",
    "destination_platform": "C-MAC",
    "destination_environment": "本番環境",
    "destination_subscription_name": "subscription_stg_PHD_Spoke",
    "destination_approver_type": "申請者と同じ",
    "destination_system_contact_person": "山田 太郎[taro.yamada]",
    "destination_system_contact_email": "taro.yamada@outlook.jp",
    "security_checklist_status": "双方完了済み",
    "cross_environment_communication": "異なる環境間通信",
    "port_22_3339_usage": "不要",
    "protect_subnet_communication": "双方に該当なし",
    "subnet_name_cmac_gmac": "test-pub-01",
    "minimum_scope_specification": "該当なし"    
}
```

# 想定するテスト結果

## 申請者/承認者の確認結果
申請者/承認者の確認結果：OK

| 項目 | 結果 | NGの理由 |
| :--- | :---: | ---: |
| 申請者のサブスクリプションRBAC確認 | OK | - |
| 対向先システムの承認者RBAC確認 | OK | - |
| 対向先システムの承認者RBAC確認 | OK | - |
| 対向先システムの承認者RBAC確認 | OK | - |

## 申請元サブスクリプション/対向先システムの確認結果
申請情報のヒアリング：不要

| 項目 | 結果 | NGの理由 |
| :--- | :---: | ---: |
| 申請元サブスクリプションIp範囲確認 | OK | - |
| 申請元サブスクリプションの該当サブネット | PrivateSubnet | - |
| 対向先サブスクリプションIp範囲確認 | OK | - |
| 対向先サブスクリプション該当サブネット | NotRequred | - |

## 制限された通信の確認結果: 
エスカレーション要否：必要

| 項目 | 結果 | NGの理由 |
| :--- | :---: | ---: |
| セキュリティチェックリストの完了有無について | OK | - |
| 環境間通信確認 | NG | 申請元：Dev 対向先:Stg |
| Azure Spoke環境におけるProtectSubnet確認 | OK | - |
| Private×Private、Public×Privateの通信について | OK | - |
| 最小範囲の範囲指定について | OK | - |
| 22,3389番の通信について | NG | 申請内容に22番または3389番が含まれるため |
