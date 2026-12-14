# Azure Firewall 穴あけ申請 承認精査

## 導入
ディレクトリ構成を維持してリポジトリへ配置する。既存の OIDC 設定と AZURE_CLIENT_ID / AZURE_TENANT_ID / AZURE_SUBSCRIPTION_ID を使用する。workflow_dispatch の request_data に tests/request.json のような JSON オブジェクトを文字列として渡す。テストデータには申請者情報が含まれるため公開リポジトリに置かないこと。

## 処理順序
prepare → check_rbac → check_ip → check_restricted → report。状態は approval-state.json に保存。RETURN / HEARING / ERROR では後続判定をスキップ。ESCALATE / NORMAL_APPROVAL は運用担当者への判定であり実際の承認・変更・通知はしない。Job Summary に結果を表示する。JSON と Markdown はランナー内に生成されるが、永続保存は設定していない。

## 実装上の前提と未確認事項
- RBAC は表示名完全一致でユーザーを一意に特定し、サブスクリプションと配下への直接割当のみ確認する。グループ経由・管理グループ継承・PIM・拒否割当は対象外。Jira の本人性は別途担保すること。
- IP は IPv4 単体/CIDR に対応。CIDR 全体が一つのサブネットに収まる必要がある。重複アドレス空間は全該当サブネットを記録する。IP 範囲表記（開始-終了）は未対応。
- ARG は閲覧可能範囲を検索する。DNS ゾーンのリンクや実際の DNS 解決経路は確認しない。複数の同名レコードは全 IP を確認する。ワイルドカード FQDN の内部解決は Notfound とする。ARG の実機スキーマ・検索範囲・ページングは導入時に検証すること。
- /24 以下のプレフィックス長は NG（添付テストの期待値と相違）。インターネットの場合は C-MAC/G-MAC 固有判定を適用しない。環境間通信は申請値を使用し、Dev/Stg は推測しない。
- 未定義の削除等はヒアリング。通常承認は人による承認を意味する。ネットワークポートは全要素を検査し、アプリケーションルールの制限ポート判定は免除する。プロトコル配列は保持するが妥当性検査は今回のフロー対象外。
- Azure CLI、Graph、OIDC の実機検証は未実施。サンプルの制限通信と複数 IP のモックテストのみ実施済み。実環境導入前に RBAC、FQDN、各分岐、異常系の結合テストが必要。
- 不正 JSON は concurrency 式で workflow 起動前に拒否される場合がある。認証失敗時は GitHub Actions のログを確認する。

## ローカルテスト
```bash
python -m unittest discover -s tests -v
```
