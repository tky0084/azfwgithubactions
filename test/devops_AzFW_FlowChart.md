```mermaid
---
config:
  flowchart:
    curve: step
---
flowchart TD
%%{ init: { 'flowchart': { 'nodeSpacing': 100, 'rankSpacing': 50 } } }%%

userRequest[1. Firewall穴あけ申請受付] --> checkRBAC[2. source_subscription_nameのサブスクリプション、または配下のリソースのRBACを確認し、reporterに何か割り当てがあるか確認し、存在すればsrcRBAC変数にOKとし、なければNGとする。]

subgraph Approval["承認フェーズ"]
    subgraph RBAC["申請者/承認者の確認"]

    checkSrcRBAC --> branchTargetCategory2{3. destination_system_typeを申請内容から取得する}
    branchTargetCategory2 --> |インターネット| ApproveNotRequired[4. destRBAC変数にOKとする]
    branchTargetCategory2 --> |クラウド・オンプレミス環境| ApprovefromTicket[5. destRBAC変数にOKとし、destination_system_contact_personとdestination_system_contact_emailを取得確認する]
    branchTargetCategory2 --> |AzureSpoke環境| checkTargetRBAC[6. destination_subscription_nameのサブスクリプション、または配下のリソースのRBACを確認し、destination_system_contact_personの表示名に何か割り当てがあるか確認し、存在すればdestRBAC変数にOKとし、なければNGとする。]

    ApproveNotRequired --> branchSrcRBAC{7. srcRBACとdestRBACが両方OKである確認する}
    ApprovefromTicket --> branchSrcRBAC
    checkTargetRBAC --> branchSrcRBAC

    branchSrcRBAC --> |yes|branchRequestType1{8. ResultRBAC変数をOKとし、request_typeを申請内容から取得する}
    branchSrcRBAC --> |No| ReturnBack[9.  ResultRBAC変数をNGとする。]
    end

subgraph IPCheck["双方のIP確認"]
  subgraph UserIPCheck["申請元IP範囲確認"]
    branchRequestType1 --> |新規or追加・変更| dataFlowDirection1{10. traffic_derectionを申請内容から取得する}

    %% アウトバウンドの場合
    dataFlowDirection1 --> |アウトバウンド| isSouceIpInVnet1[11. source_ipを申請内容から取得し、source_subscription_nameのサブスクリプション配下に存在する仮想ネットワーク情報を確認し、仮想ネットワークのIP範囲に属していることと、source_ipがどのサブネットのiP範囲に位置しているか確認し、サブネット名を取得する]

    %% インバウンド
    dataFlowDirection1 --> |インバウンド| branchRuleType1{12. rule_typeを申請内容から取得する。}
    branchRuleType1　--> |ネットワークルール| destinationType1{13. destination_typeを申請内容から取得}
    branchRuleType1 --> |アプリケーションルール| resolveIpv41{14. destination_fqdnを申請内容から取得し、ResourceGraphからAレコードを検索して紐づくIPv4アドレスを取得する。存在しない場合はNotfoundの結果とする}
    destinationType1 --> |IPv4| isDestinationIpVnet1[15. destination_ipを申請内容から取得し、source_subscription_nameのサブスクリプション配下に存在する仮想ネットワーク情報を確認し、仮想ネットワークのIP範囲に属していることと、destination_ipがどのサブネットのiP範囲に位置しているか確認し、サブネット名を取得する] 
    destinationType1 --> |FQDN| resolveIpv41
    resolveIpv41 --> isDestinationIpVnet1
  end

  subgraph targetIpCheck["対抗先のIP範囲確認"]
    isSouceIpInVnet1 --> branchTargetCategory1{16. destination_system_typeを申請内容から確認}
    isDestinationIpVnet1 --> branchTargetCategory1

    %% インターネット
    branchTargetCategory1 --> |インターネット|dataFlowDirection2{17. traffic_derectionを確認}
    dataFlowDirection2 --> |インバウンド| returnBack1[18. destIPcheckResult変数をNGとする]

    %% クラウド・オンプレミス環境
    branchTargetCategory1 --> |クラウド・オンプレミス環境| checksegment[19. destination_platformがC-MACまたはG-MACの場合、申請内容からsubnet_name_cmac_gmacを取得する]
    checksegment --> environmentType1[20. destination_environmentを申請内容から取得する。]

    %% AzureSpoke環境
    branchTargetCategory1　--> |AzureSpoke環境| dataFlowDirection3{21. destination_subscription_nameのサブスクリプションの親管理グループを確認してdestSubEnv変数に格納する。また、traffic_derectionを申請内容から確認する。}

    %% インバウンド
    dataFlowDirection3 --> isSourceIpInVnet2[22. source_ipを申請内容から取得し、destination_subscription_nameのサブスクリプション配下に存在する仮想ネットワーク情報を確認し、仮想ネットワークのIP範囲に属していることと、source_ipがどのサブネットのiP範囲に位置しているか確認し、サブネット名を取得する]

    %% アウトバウンド
    dataFlowDirection3 --> |アウトバウンド|branchRuleType2{23.rule_typeを申請内容から取得する。}
    branchRuleType2 --> |ネットワークルール| destinationType2{24. destination_typeを申請内容から取得}
    branchRuleType2 --> |アプリケーションルール| resolveIpv42{25. destination_fqdnを申請内容から取得し、ResourceGraphからAレコードを検索して紐づくIPv4アドレスを取得する。存在しない場合はNotfoundの結果とする}
    destinationType2 --> |IPv4| isDestinationIpInvnet2[26. destination_ipを申請内容から取得し、destination_subscription_nameのサブスクリプション配下に存在する仮想ネットワーク情報を確認し、仮想ネットワークのIP範囲に属していることと、destination_ipがどのサブネットのiP範囲に位置しているか確認し、サブネット名を取得する]
    destinationType2 --> |FQDN| resolveIpv42
    resolveIpv42 --> isDestinationIpInvnet2

    %% Security Check
    environmentType1 --> branchTargetTrust[27. 申請元サブスクリプションIp範囲確認がOKの場合と、AzureSpokeのみ対向先サブスクリプションのIP範囲がOKだった場合はResultSystemcheck変数をOKとする。]
    isSourceIpInVnet2 --> branchTargetTrust
    isDestinationIpInvnet2 --> branchTargetTrust
    dataFlowDirection3 --> |アウトバウンド| branchTargetTrust
    branchTargetTrust --> |NG| hearing1{28. ResultSystemcheck変数をNGとする} 
  end
end

subgraph restrictedTraffic["制限された通信の確認"]
  branchTargetTrust --> |OK| isRestictedTraffic[29. 制限された通信の確認（後述参照）]
  isRestictedTraffic --> branchRestrictedTraffic{30. 制限された通信があったか結果の確認}

  %% エスカレーション
  branchRestrictedTraffic -->|NG| Escalation{31. セキュリティ部門へエスカレーション文章を作る}
  Escalation --> branchExRule{32. ProtectSubnetの通信があるか、または3389番の通信を要するか}
  branchExRule -->|YES| createExRule[33. エスカレ後、親ポリシーに入力するよう結果を格納]
  branchExRule -->|No| createExRule2[33. エスカレ後、子ポリシーに入力するよう結果を格納]
end
end
```

# 制限された通信の確認について
## セキュリティチェックリストの完了有無について
-   "security_checklist_status"が "双方完了済みで"あるか確認し、それ以外の場合はNGの結果を格納する。
## 環境間通信確認
- "cross_environment_communication"が"同じ環境間通信"であるか確認し、それ以外の場合はNGの結果を格納する。
## Azure Spoke環境におけるProtectSubnet確認
- source_ipかdestination_ipが属するサブネットが"ProtectSubnet"であった場合もNGの結果を格納する。
- destination_platformが"AzureSpoke環境"の場合はsource_ipかdestination_ipの両方を確認する。
- destination_platformが"AzureSpoke環境"以外の場合は申請元サブスクリプションの情報のみ確認する。
## Private×Private、Public×Privateの通信について
- "protect_subnet_communication"が "双方に該当なし",であるか確認し、それ以外の場合はNGの結果を格納する。
- "destination_platform"がC-MACまたはG-MACの場合のみ、"subnet_name_cmac_gmac"に"-Pr-"を含んでいないか確認し、それ以外の場合は"双方に該当なし"の場合でもNGの結果を格納する。
- 「Azure Spoke環境におけるProtectSubnet確認」がNGだった場合は本項目もNGとする。
## 最小範囲の範囲指定について
- "minimum_scope_specification": "該当なし" であるか確認し、それ以外の場合はNGの結果を格納する。
- source_ipかdestination_ipに/24以上の範囲のCIDRが含まれる場合もNGとする。/25はOKとする。
- source_ipかdestination_ip、destination_fqdn、port_netに「*」が指定されている場合はNGとする。(FQDNの*.test.comのような指定はOKとする。)
## 22,3389番の通信について
- "port_22_3339_usage"が"不要"であるか確認し、それ以外の場合はNGの結果を格納する。
- 申請内容より"port_net"に22,3389、あるいはそれらが含まれる範囲(1-4000など)がある場合もNGとする。アプリケーションルールの場合はOKとする。

***

# FQDNの名前解決について
ResourceGraphで以下のクエリを実行する。XXXXXXにはdestination_ipがはいる。

```
dnsresources
| shere type =~ "microsoft.network/privatednszones/a"
| mv-expand records = properties.recors
| extend ipv4Address = records.ipv4Address
| extend privatelinkfqdn = strcat(name, ".", managedBy)
| where privatelinkfqdn =~ "XXXXXX"
| project name, ipv4Address, managedBy, privatelinkfqdn
```

上記で該当するものがない場合、以下のクエリを実行する。XXXXXXにはdestination_ipがはいる。
```
resources
| shere type =~ "Microsoft.network/networkInterfaces"
| mv-expand inConfiguration = properties.inConfiguration
| extend ipConfproperties = inConfiguration.properties
| extend ipv4Address = ipConfproperties.privateIPAddress
| mv-expand fqcn = ipConfproperties.privateLinkConnectionProperties.fqdn
| where fqdn =~ "XXXXXXX"
| project ipv4Address, fqdn
```