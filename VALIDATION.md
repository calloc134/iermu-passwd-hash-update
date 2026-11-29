# 実装・検証結果

実装先: `/home/user/git-space/iermu-debug-playground/nas-cifs-probe/`。
コピー元: `/home/user/git-space/iermu-analyze-shell/nas-cifs-probe/`、コミット `f2976ce`。
検証日: 2026-10-10 JST。Rust/Cargo 1.97.1。元リポジトリのソースは変更していない。

## 最終実装

- `camera-cifs <CAMERA_IP> [--nas-server-ip <IPv4>]`。NAS用の自分のIPを変更できる。省略時は `192.168.58.2`。引数不正は非ゼロ終了、ヘルプは通信なし。
- すべての固定値を `src/bin/camera-cifs/config.rs` に集約。
- CMSユーザー名・パスワードは本家と同じ値を直接設定。ユーザーが公開共通値と確認し、コミットを指定した。
- NASユーザー名は指定NAS IPから `ur_<IP>_er` を生成（例: `ur_192.168.58.10_er`）。NASパスワードは `test-pass`。
- ローカル設定と専用featureは削除。通常ビルドで取り込み、実行時の外部設定も不要。
- 未設定・プレースホルダー・入力不正は通信前に停止する検証を維持。
- `CmsCredentials::new()` に検証と40バイトエンコードを共通化。既存 `from_file()` の制約を維持。
- `login_session()`、`CmsLimits::default()`、`NasCredentials::new()`、`CifsNasConfig::new()`、`request_mount()` を再利用。
- CMSポート3357、既存の6000ms期限。版取得・ログイン後、同じ接続でCIFS設定要求を1回送る。
- 既存 `NasMountSummary` をJSON出力。認証成功・マウント完了を示すフラグはfalseのまま。
- 拒否・通信エラーは標準エラーと終了コード1。資格情報や受信本文を出力しない。
- 自動リトライ・再接続・再送・設定復元なし。送信後のエラーでは状態不明の可能性を表示。
- NASモック、観測・SMB分類コード、モック専用テストを含めない。
- CLIは `camera-cifs` のみに整理。詳細CLIとその専用テストを削除。

## 以前の検証記録

以下の結果は詳細CLI削除前の検証記録。今回の整理後には再実行していない。

| 実行コマンド | 結果 |
| --- | --- |
| `cargo fmt --all -- --check` | 成功 |
| `cargo clippy --offline --locked --all-targets -- -D warnings` | 成功、警告なし |
| `cargo test --offline --locked` | 全92件成功 |
| `cargo build --offline --locked --release --bin camera-cifs` | 成功 |

| テスト分類 | 件数 |
| --- | ---: |
| 資格情報 | 5 |
| camera-cifs ロジック・ループバック | 13 |
| camera-cifs プロセス | 4 |
| 既存カメラ入力・オフライン検証・TCP接続 | 7 |
| 既存CIFS設定・応答・CLI | 19 |
| 既存詳細CLIプロセス | 8 |
| 既存CMSログイン | 18 |
| 既存CMS読み取り | 18 |
| 合計 | 92 |

当時のテスト通信はすべてループバック。新CLIの通信試験には注入した合成資格情報を使い、実機設定は送らない。
CMS定数が本家と一致すること、およびローカル設定・featureが残っていないことも確認した。
実装中には合成設定を使ったreleaseバイナリそのものでも、ループバック3357で受付・拒否、
要求1回、接続1回、ヘルプ通信なし、機密非出力を確認した。
追加要件としてNAS IPのCLIオプションとIP由来のユーザー名生成を実装。
既定値・上書き・不正IPの通信前拒否、NASユーザー名とテキスト/数値IPのwire反映を検証した。
共通fixtureは期待ユーザー名を引数で受け取り、既存CLI試験と新CLI試験の両方で使う。
CMS/CIFS通信ロジックに変更はない。

コピー元の現行NAS文字種制限と矛盾する2テストを、現在の長さ・NUL制約に合わせた。
旧モック用ファイルに混在していたカメラ側7テストは `camera_validation.rs` に保存。
clippyの既存の入れ子if警告も同値の条件式へ整理した。

## 実行例

~~~sh
cd /home/user/git-space/iermu-debug-playground/nas-cifs-probe
cargo build --offline --locked --release --bin camera-cifs
target/release/camera-cifs --help
target/release/camera-cifs 192.168.58.1
target/release/camera-cifs 192.168.58.1 --nas-server-ip 192.168.58.10
~~~

NAS IPは `--nas-server-ip` で変更し、NASユーザー名も連動する。NAS側に対応するアカウントを用意する。
その他の固定値とユーザー名の接頭辞・接尾辞 `NAS_USERNAME_PREFIX` / `NAS_USERNAME_SUFFIX` は [config.rs](src/bin/camera-cifs/config.rs) で変更し、再ビルドする。

## 実機未検証事項

新CLIによる実機設定送信、CMS認証成功判定、SMBマウント完了、録画保存、容量単位、他機種/FW互換性は未検証。
設定受付とマウント完了は区別する。通信が失敗しても設定済みの可能性があり、自動再送・復元はしない。
実際の保存には、固定NAS資格情報が利用できる互換性のあるSMB共有が必要。

## 追加した全ファイル

以下すべてがこの作業場所への新規追加。分類はコピー元との比較。
ビルド生成物 `target/` はGit対象外。

| ファイル | コピー元との差分 |
| --- | --- |
| [.gitignore](.gitignore) | コピーして変更 |
| [Cargo.lock](Cargo.lock) | コピーそのまま |
| [Cargo.toml](Cargo.toml) | コピーして変更 |
| [README.md](README.md) | コピーして変更 |
| [src/bin/camera-cifs/config.rs](src/bin/camera-cifs/config.rs) | 新規作成 |
| [src/bin/camera-cifs/tests.rs](src/bin/camera-cifs/tests.rs) | 新規作成 |
| [src/bin/camera-cifs.rs](src/bin/camera-cifs.rs) | 新規作成 |
| [src/cms.rs](src/cms.rs) | コピーそのまま |
| [src/credentials.rs](src/credentials.rs) | コピーして変更 |
| [src/lib.rs](src/lib.rs) | コピーして変更 |
| [src/nas.rs](src/nas.rs) | コピーして変更 |
| [tests/camera_cifs_process.rs](tests/camera_cifs_process.rs) | 新規作成 |
| [tests/camera_validation.rs](tests/camera_validation.rs) | 新規作成 |
| [tests/cifs_mount.rs](tests/cifs_mount.rs) | コピーして変更 |
| [tests/cms_login.rs](tests/cms_login.rs) | コピーそのまま |
| [tests/cms_readonly.rs](tests/cms_readonly.rs) | コピーそのまま |
| [tests/common/cifs_peer.rs](tests/common/cifs_peer.rs) | 新規作成 |
| [VALIDATION.md](VALIDATION.md) | 新規作成、最終検証記録 |
