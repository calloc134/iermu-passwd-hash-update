# camera-cifs

カメラのIPv4アドレスと任意のNASサーバーIPv4を受け取り、`files` ディレクトリをHTTP配信した後、CMSログイン交換とCIFS NAS設定要求を行うRust CLI。
`../../iermu-analyze-shell/nas-cifs-probe` のライブラリ・合成テストを再利用した独立プロジェクト。
元リポジトリへのパス依存はなく、元リポジトリのソースは変更していない。
このプロジェクトのCLIは `camera-cifs` のみ。不要なNASモック・受信観測コードは含めていない。

## iermuカメラでの利用

1. カメラの電源を入れ、PCのWi-Fi一覧からSSIDが `iermu` で始まるカメラのアクセスポイントを選ぶ。必要ならカメラのラベルや画面でSSIDを確認する。
2. 接続パスワードに `cmsiermu2013` を入力する。
3. PCがカメラのAPに接続した状態で、カメラ自身のIPv4アドレスとPCに割り当てられたIPv4アドレスを確認する。PCのIPはそのWi-Fi接続の詳細から確認する。カメラのIPは機種・設定で異なるため、実際の値を使う。
4. `nas-cifs-probe` ディレクトリでビルドし、カメラIPとPCのIPを指定して実行する。

```sh
cargo build --offline --locked --release --bin camera-cifs
target/release/camera-cifs <カメラのIPv4> --nas-server-ip <PCのIPv4>
```

例えば、カメラが `192.168.58.1`、PCが `192.168.58.10` の場合は次のように実行する。

```sh
target/release/camera-cifs 192.168.58.1 --nas-server-ip 192.168.58.10
```

`--nas-server-ip` にはカメラから到達できるPCのWi-Fi側IPv4を指定する。PCでファイアウォールを使っている場合は、カメラからPCへのTCP 8080番（ファイル配信）とCIFS/SMB接続を許可し、実際に使う共有とアカウントを用意する。処理はカメラのNAS設定を変更する可能性がある。成功表示は設定要求への応答を示し、実際のSMBマウントや録画保存の完了は確認しない。

## ビルドと実行

このディレクトリで実行する。依存がキャッシュにない場合は `--offline` を外す。

```sh
cargo build --offline --locked --release --bin camera-cifs
target/release/camera-cifs --help
target/release/camera-cifs 192.168.58.1
# NAS用の自分のIPを変更する場合
target/release/camera-cifs 192.168.58.1 --nas-server-ip 192.168.58.10
```

CMS資格情報、NASパスワード、共有名、容量はバイナリに埋め込まれる。ローカル設定ファイルやfeature指定は不要。
引数不足・余分な引数・IPv6・不正な IPv4 はエラー。`--help` は通信しない。
`--nas-server-ip <IPv4>` は、カメラから到達できる自分のPC/NASのIPを指定する。省略時は `192.168.58.2`。
このオプションはPCのネットワーク設定を変更したり、IPを自動検出したりはしない。
パスワード、共有名、容量、CMSポート、タイムアウトを変更する実行時引数はない。

## 通信と出力

1. `nas-cifs-probe/files` を `0.0.0.0:8080` で配信開始し、メインスレッドでHTTP接続を待ち受ける。`GET` と `HEAD` に対応し、ディレクトリURLでは `index.html` を返す。
2. 別スレッドで指定IPv4のTCP 3357に接続する。
3. CMSプロトコル版を問い合わせ、通常ログイン交換を行う。
4. 同じ接続でCIFS設定要求を1回だけ送る。
5. 応答を解析して接続を閉じ、既存 `NasMountSummary` のJSONを標準出力に表示する。

起動時に待受アドレスを標準エラーへ表示し、各HTTPアクセスと応答もログに出す。ポート8080が使用中、または `files` ディレクトリがない場合は、カメラへ接続する前にエラー終了する。カメラ設定処理後も1分間、フォアグラウンドでHTTP接続を待ち受ける。

新CLIは通信と設定変更を内部で明示的に許可する。
プロトコル処理、応答解釈、期限処理は既存APIを再利用する。
接続・版取得・ログインで共通の6000ms期限を使い、CIFS要求には別の6000ms期限を使う。
自動リトライ・再接続・再送・設定復元はない。

成功JSONには対象カメラ、`login_exchange_completed`、`nas_requests_sent`、
`nas_configuration_accepted`、NAS応答長と受付の意味を含む。
`authentication_verified`、`mount_execution_verified`、`mount_completion_verified` はfalseを維持する。
ログイン応答受信は認証成功の証明にせず、CIFS受付はSMBマウント完了・録画保存成功を示さない。

拒否・応答不正・通信エラーは標準エラーと終了コード1。成功JSONは出力しない。
資格情報・受信本文・認証payloadを出力しない。
CIFS送信後のエラーでは設定状態が不明になる可能性を表示し、再送しない。
実行のたびに既存NAS設定を変更する可能性があり、実際のSMB共有は別途必要。

## 検証

```sh
cargo fmt --all -- --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo test --offline --locked
cargo build --offline --locked --release --bin camera-cifs
```

自動テストはループバックと合成値だけを使用し、実機に設定を送らない。
既存CIFS fixtureを [tests/common/cifs_peer.rs](tests/common/cifs_peer.rs) に共通化し、新CLIでも再利用する。
NAS IPの既定値・変更・不正入力・IP由来のユーザー名とNASアドレスのwire一致、
入力・未設定・長さ・NUL・機密非出力、1バイト/全体echo、拒否、タイムアウト、不正応答、
再送・再接続なしを検証する。

コピー元の現行NAS文字種制限と矛盾する2テストを、現在の長さ・NUL検証に合わせた。
`NasIntent::validate()` の入れ子ifは最新clippyに合わせて同値の条件に整理した。
CMS通信、CIFSエンコード、応答処理、期限処理のロジックは変更していない。

全ファイル一覧と実施結果は [VALIDATION.md](VALIDATION.md) に記録する。
実機動作、認証成功、SMBマウント、録画保存、容量単位、他機種/FW互換性は未検証。
