# 脅威モデル: xxxxxtech/juice-shop

> 出典: リポジトリ内の `threat-model.json`（OWASP Threat Dragon 形式）、`SECURITY.md`、`AGENTS.md`、`infrastructure/README.md`、ソースコード・IaC の直接調査、およびユーザー回答（2026-12-02）。

## 1. システム概要と信頼境界

OWASP Juice Shop は、EC サイト型の Web アプリケーション（Node.js / Express バックエンド + Angular SPA フロントエンド + SQLite / MarsDB）をベースに、多数のハッキングチャレンジ（`data/static/challenges.yml`）とコーディングチャレンジ（`data/static/codefixes/`）を実装したリポジトリのフォークである。

- **ユーザー前提（2026-12-02 回答）**: 本リポジトリは**実運用またはその土台**として扱い、**インターネットに公開**する。意図的に組み込まれたチャレンジ脆弱性も含めて**すべて本物の脆弱性として評価**し、`infrastructure/terraform/` も実際の AWS デプロイ対象として扱う。

### 信頼境界
1. **インターネット（ブラウザ / クライアント） ⇔ Express サーバー（`server.ts`、ポート 3000）**: TLS 終端（ALB 等）の有無を含む外部 HTTP/WebSocket 境界。認証は RS256 JWT（`lib/insecurity.ts` の `authorize` / `isAuthorized`）。
2. **Express サーバー ⇔ データストア**: Sequelize 経由の SQLite（`models/`、`data/juiceshop.sqlite`）およびインメモリ NoSQL の MarsDB（`data/mongodb.ts`）。
3. **アプリケーションプロセス ⇔ ホスト / コンテナ / 外部ネットワーク**: ローカルファイルシステム（`ftp/`、`uploads/`、`frontend/dist/`）、`node:vm` + `notevil` サンドボックス（`routes/b2bOrder.ts`）、外部 HTTP 取得（`routes/profileImageUrlUpload.ts` の `fetch`）、LLM API 接続（`config/default.yml` の `chatBot.llmApiUrl`）。
4. **IaC / CI ⇔ AWS クラウド環境・リポジトリ**: `infrastructure/terraform/` および `terraform/`（AWS ECS Fargate、ALB、EFS、IAM、パブリックサブネット・SG）、`.github/workflows/` の GitHub Actions パイプライン。

## 2. コンポーネント

| コンポーネント名 | 対象範囲 |
|---|---|
| `Frontend` | `frontend/src/`（Angular SPA） |
| `API` | `server.ts`、`routes/`、`views/`（Express REST / `finale-rest` 自動 CRUD `/api/*`、`/rest/*`、`/b2b/v2`、Socket.IO） |
| `Auth` | `lib/insecurity.ts`、`routes/login.ts`、`routes/2fa.ts`、`routes/passkey.ts`、`routes/resetPassword.ts`、`routes/changePassword.ts`、`routes/securityQuestion.ts` |
| `Data` | `models/`、`data/`（シードデータ、`data/static/`、MarsDB） |
| `Challenge Engine` | `lib/challengeUtils.ts`、`lib/antiCheat.ts`、`lib/codingChallenges.ts`、`routes/vulnCodeSnippet.ts`、`routes/vulnCodeFixes.ts`、`routes/continueCode.ts`、`rsn/` |
| `Infrastructure` | `Dockerfile`、`infrastructure/`、`terraform/`、`vagrant/`、`.github/workflows/`、`monitoring/` |

## 3. エントリーポイントと到達者

- **未認証で到達可能（インターネット全体）**:
  - Angular SPA 静的配信、`/rest/user/login`、`/api/Users`（POST セルフ登録）、`/rest/products/search`、`/rest/user/reset-password`、`/rest/user/security-question`
  - 公開・半公開ファイル／情報エンドポイント: `/ftp`（`routes/fileServer.ts`）、`/encryptionkeys`（`routes/keyServer.ts`）、`/support/logs`（`routes/logfileServer.ts`）、`/.well-known`、`/api-docs`（Swagger UI）、`/metrics`（Prometheus）、`/redirect`（`routes/redirect.ts`）
  - ファイルアップロード・画像取得等: `/file-upload`（`routes/fileUpload.ts`）、`/profile/image/url`（`routes/profileImageUrlUpload.ts`）、`/profile/image/file`
- **要 JWT 認証（`security.isAuthorized()` 等）**:
  - `/rest/basket`、`/api/BasketItems`、`/api/Cards`、`/rest/wallet/balance`、`/rest/order-history`、`/b2b/v2/orders`、`/api/Complaints`、`/rest/user/change-password`、`/rest/2fa/*` 等
- **ロールとアカウント取得**: `customer` / `deluxe` / `accounting` / `admin`（`lib/insecurity.ts`）。インターネット上の誰でもセルフ登録で `customer` アカウントを取得可能（ユーザー回答）。

## 4. 資産とデータ感度

- **最重要資産（ユーザー指定）**:
  - **顧客の個人情報・アカウント**: `UserModel`（メール、パスワードハッシュ、ロール、TOTP シークレット）、`AddressModel`、`PrivacyRequestModel`、`SecurityAnswerModel`、JWT 署名鍵・セッション情報（`lib/insecurity.ts`、`routes/login.ts`、`routes/2fa.ts`、`routes/passkey.ts`、`routes/resetPassword.ts`）
  - **決済情報**: `CardModel`（カード情報）、`WalletModel`（残高）、`routes/payment.ts`、`routes/wallet.ts`、`routes/order.ts`、`routes/coupon.ts`
- **インフラ・実行基盤資産**:
  - AWS ECS Fargate クラスター、EFS（SQLite データ永続化）、ALB、IAM 実行ロール（`infrastructure/terraform/`、`terraform/`）
  - コンテナ実行ホスト・周辺ネットワーク（SSRF・RCE・コンテナ設定不備による侵害対象）
  - GitHub Actions ワークフローと CI シークレット（`.github/workflows/`）

## 5. 攻撃者プロファイル

ユーザー回答（2026-12-02）により、インターネット公開かつ実運用前提のため、以下のすべての攻撃者を脅威対象とする。

1. **未認証のインターネット上の攻撃者**: 公開エンドポイントから直接認証回避、SQLi、XXE、ファイル読取、SSRF 等を狙う。
2. **自己登録ユーザー（`customer` ロール）**: 誰でも取得できる一般アカウントから、IDOR、権限昇格（`admin` / `accounting` / `deluxe`）、他顧客の個人情報・決済情報の窃取・改ざん、ウォレット不正操作、RCE を狙う。
3. **インフラ・クラウド到達者**: 公開セキュリティグループ、EFS IAM 認証無効（`infrastructure/terraform/main.tf` の `iam = "DISABLED"`）、ALB HTTP 平文通信、パブリック IP 付与 ECS タスク、コンテナ設定不備、SSRF 経由で AWS 環境・永続データへ到達する。
4. **サプライチェーン / CI 攻撃者**: `.github/workflows/` の権限設定不備や依存パッケージの脆弱性を悪用する。

## 6. 既存の対策

- `challenges.safetyMode`（`config/default.yml` では `auto`、`lib/utils.ts`）: Docker/Heroku 等の特定環境で一部高リスクチャレンジを無効化する仕組み（ただし実運用では明示設定が未確認）。
- `node:vm` + `notevil`（`routes/b2bOrder.ts`）: タイムアウト 2000ms 付きだが、`node:vm` はセキュリティ境界ではない。
- `helmet` の一部機能（`noSniff` / `frameguard` 等）、一部エンドポイントでの `express-rate-limit`、アップロードサイズ制限（`routes/fileUpload.ts`）。
- ルート `Dockerfile` は distroless（`gcr.io/distroless/nodejs24-debian13`）かつ非 root（`USER 65532`）。一方で `infrastructure/Dockerfile` は別定義。
- `routes/payment.ts` ではカード番号の下 4 桁以外をマスクして返却し、`UserId` 条件でフィルタリングしている（ただし `req.body.UserId` はミドルウェア `security.appendUserId()` に依存）。

## 7. セキュリティ不変条件（Security Invariants）

本リポジトリは意図的脆弱性を多数含むが、ユーザー前提により**チャレンジ由来の破れもすべて本物のギャップとして扱う**。

- **認証（CWE-287 / CWE-798 / CWE-347）**:
  - 不変条件: すべての認証トークン検証は `lib/insecurity.ts` の `isAuthorized()`（`express-jwt`）と安全な秘密鍵管理・強固なアルゴリズムで行い、パスワードはソルト付き低速ハッシュ（bcrypt/Argon2 等）で保存し、ログインクエリはパラメータ化する。
  - 既知のギャップ・危険パターン: `lib/insecurity.ts` に RSA 秘密鍵と HMAC 鍵がハードコードされ、`hash()` がソルトなし MD5 を使用。`routes/login.ts` が `req.body.email` を文字列連結で `sequelize.query()` に渡しており SQLi で認証回避可能。`encryptionkeys/jwt.pub` が `/encryptionkeys` で公開されておりアルゴリズム混同リスクもある。
- **認可・アクセス制御 / IDOR（CWE-639 / CWE-285 / CWE-862）**:
  - 不変条件: ユーザー固有リソース（`BasketModel`、`CardModel`、`WalletModel`、`AddressModel`、`UserModel`、`Order`）への全操作は、JWT から検証済みユーザー ID を取得して所有者チェックを行い、管理者・経理操作はロール検証ミドルウェア（`isAccounting` 等）を必ず通す。
  - 既知のギャップ・危険パターン: `server.ts` の `finale-rest` 自動生成エンドポイントや一部カスタムルートで所有者チェックやロールチェックが欠落またはバイパス可能。`routes/wallet.ts` の `addWalletBalance` は `req.body.balance` の正値検証を行わず `WalletModel.increment` に渡している。`routes/payment.ts` / `routes/wallet.ts` は `req.body.UserId` に依存しており、ミドルウェア適用漏れがあれば IDOR に直結する。
- **インジェクション（SQL / NoSQL / コード実行 / SSTI）（CWE-89 / CWE-943 / CWE-94 / CWE-1336）**:
  - 不変条件: データベースアクセスは Sequelize のモデル API（`findOne`、`findAll` 等）またはバインドパラメータのみを使用し、ユーザー入力を動的に評価（`vm.runInContext`、`notevil`、MarsDB `$where`、テンプレートレンダリング）しない。
  - 既知のギャップ・危険パターン: `routes/login.ts` や `routes/search.ts` での生 SQL 文字列連結、`routes/b2bOrder.ts` での `vm.runInContext('safeEval(orderLinesData)')`、`routes/trackOrder.ts` / レビュー系での MarsDB `$where` クエリ、Pug/Handlebars テンプレートへの未検証入力。
- **SSRF・外部通信（CWE-918）**:
  - 不変条件: サーバー側からの外部 URL 取得は許可ドメインリスト・スキーム制限（`https:` のみ）・プライベート IP / リンクローカル（`169.254.169.254` 等の AWS IMDS）遮断を必須とする。
  - 既知のギャップ・危険パターン: `routes/profileImageUrlUpload.ts` がユーザー指定の `req.body.imageUrl` を検証せず `fetch(url)` しており、AWS ECS 環境ではメタデータや内部ネットワークへの SSRF に直結する。
- **XSS / CSRF / CORS（CWE-79 / CWE-352 / CWE-942）**:
  - 不変条件: Angular のデフォルトサニタイズとサーバー側の `sanitizeSecure` を維持し、CORS は信頼オリジンのみに制限、状態変更エンドポイントには CSRF 対策を適用する。
  - 既知のギャップ・危険パターン: `frontend/src/` 内での `bypassSecurityTrustHtml` 等のエスケープハッチ、`server.ts` での無制限 `cors()`、`lib/insecurity.ts` の弱い `sanitizeLegacy`、認証トークンの Cookie/ヘッダ併用。
- **パストラバーサル・ファイル処理・XXE（CWE-22 / CWE-434 / CWE-611）**:
  - 不変条件: ファイルパス解決時はベースディレクトリ配下に収まることを `path.resolve` + プレフィックス検証で確認し、アーカイブ展開時のエントリパスを検証、XML/YAML パース時は外部実体展開と任意型デシリアライズを無効化する。
  - 既知のギャップ・危険パターン: `routes/fileServer.ts` の `cutOffPoisonNullByte` による拡張子チェック回避、`routes/fileUpload.ts` での ZIP 展開（Zip Slip）・XML 解析（XXE）・YAML 処理、`routes/profileImageUrlUpload.ts` でのファイル書き込み。
- **シークレット・暗号（CWE-321 / CWE-327 / CWE-200）**:
  - 不変条件: 秘密鍵・API 鍵・セッション鍵は環境変数またはシークレットマネージャ（AWS Secrets Manager 等）から注入し、リポジトリや公開エンドポイントに含めない。
  - 既知のギャップ・危険パターン: `lib/insecurity.ts` のハードコード秘密鍵・HMAC 鍵、`encryptionkeys/`、`ctf.key`、`/support/logs` によるアクセスログ公開。
- **IaC・コンテナ・サプライチェーン（CWE-732 / CWE-250 / CWE-829）**:
  - 不変条件: Terraform はプライベートサブネット・HTTPS 強制・最小権限 IAM・EFS IAM 認証有効・暗号化有効で構成し、コンテナは最小ベースイメージ・非 root を維持、GitHub Actions は最小権限 `permissions` と固定 SHA アクションを使う。
  - 既知のギャップ・危険パターン: `infrastructure/terraform/main.tf` では ECS タスクに `assign_public_ip = true`、EFS の `iam = "DISABLED"`、ALB HTTP リスナー（平文）、`local-exec` による Docker ビルド/プッシュ等がある。`infrastructure/Dockerfile`・`infrastructure/docker-compose.yml`・`terraform/`・`.github/workflows/` の権限設定も実デプロイ前提で要監査。

## 8. スコープ外・受容リスク

- ユーザー指定のスコープ外・受容リスクはなし。
- OWASP Juice Shop の意図的チャレンジ脆弱性および `infrastructure/terraform/` 配下の IaC もスコープ内とし、すべて本物の脆弱性として評価する（ユーザー回答 2026-12-02）。

## 9. 優先度付けの方針（ユーザー回答に基づく）

- **原則**: インターネット公開・実運用前提・スコープ外なしのため、スキャナの重大度判定（到達性・悪用容易性・影響の総合評価）を基準とし、「意図的チャレンジであること」を理由に重大度を下げない。
- **引き上げ基準**: スキャナが到達経路を確認し悪用可能と評価した検出（難悪用・未検証を除く）のうち、ユーザーが最重要資産に指定した**顧客の個人情報・アカウント**または**決済情報（カード・ウォレット）**の窃取・改ざん・乗っ取りに直結するものは、必要に応じて優先度を引き上げる。

## 10. 未解決の質問

- 実運用時に使用する設定プロファイル（`config/default.yml` 以外か、`challenges.safetyMode` の設定値）
- AWS デプロイ時に `infrastructure/terraform/` とルート `terraform/` のどちらを正とするか、および WAF / HTTPS 終端構成の有無
