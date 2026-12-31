# ShieldDesk 資安防護台

下載：[最新版本](https://github.com/Pearlmilktea225/ShieldDesk/releases/latest)

由哥布林商人工作室開發，簽章製作者為珍奶。

Windows 背景防護程式，附 Android 檢查 App 與 Apple 裝置用的惡意網址過濾描述檔。

## Windows

- 監控下載、桌面、文件與圖片資料夾，隔離偽裝檔案與含巨集的假文件
- 誘餌檔案偵測勒索行為，凍結程式並從備份救回檔案
- 將備份匯出到隨身碟或外接硬碟，逐一核對內容
- 檢查隨身碟、可疑程式、開機啟動項目與工作排程
- 檢查網址、外洩密碼與目前連線的程式
- 檢查瀏覽器擴充功能的權限，停用或恢復開機啟動項目
- 用檔案指紋查詢雲端惡意檔案紀錄，並可從右鍵選單掃描
- 偵測並還原被竄改的 hosts、代理伺服器與根憑證
- 檢查簡訊、聊天訊息與 `.eml` 郵件的詐騙特徵
- 找出遠端桌面、SMB1、自動登入與來賓帳號等弱點
- 匯出可列印的資安報告
- 一鍵開啟 Defender、防火牆、受控資料夾存取與惡意網址過濾
- 自動更新，只安裝通過 Ed25519 簽章的版本
- 教學模式：同一網路的電腦按下加入後，可以同步教學進度，並在對方允許後協助開啟防護

使用 Go 1.27.5 編譯，可得到和發布檔簽章前完全相同的內容：

```
cd windows
GOOS=windows GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags "-s -w -H windowsgui" -o ShieldDesk.exe .
```

## Android

列出來源不明又能讀取簡訊、通知或控制螢幕的 App，檢查系統設定，並可從分享選單檢查網址。

需要 JDK、aapt、dalvik-exchange、zipalign、apksigner 與 android-sdk-platform-23：

```
cd android
bash build.sh
```

`build.sh` 第一次執行會產生測試用簽章金鑰。正式發布請改用自己的金鑰與密碼。

## iPhone、iPad、Mac

從發布頁安裝已簽章的 `ShieldDesk-DNS.mobileconfig`，系統會改用 Cloudflare 1.1.1.2 加密 DNS。

## 已知限制

- 每次修改都會在 Windows Server 2025 上自動測試，尚未在各版本 Windows 10 與 11 上完整驗證
- 使用自行製作的簽章憑證，不是公開憑證機構核發。Windows 仍可能顯示「不明的發行者」，iPhone 會顯示「未驗證」
- 不能取代 Microsoft Defender 或其他防毒軟體
- 教學模式使用 TCP 47810 與 UDP 47811，網路若隔離裝置就無法連線

## 發布新版本

1. 更新 `windows/main.go`、`windows/app.rc` 與 `android/AndroidManifest.xml` 的版本
2. 執行 `bash tools/release.sh 金鑰資料夾`，編譯並簽署 Windows、Android 與 Apple 的檔案
3. 將 `release/` 推送到 `main`，GitHub Actions 會重新編譯、附上簽章並核對雜湊，任何一項簽章不符就不會發布

簽章與更新用的金鑰不可放進這個專案。

## 確認簽章

| 平台 | 憑證 SHA-256 |
| --- | --- |
| Windows、Apple | `4c7c891cb01e3d2914eb70e277e0688c5dbb508545d80975035ecd6981367932` |
| Android 9 以上 | `9c3b905ca756fae3c53ab6e07cbbc28008c5b4dbc2dc320e566b94bbe318771c` |
| Android 8 | `6294cc21257931c627166e1013be3d0b3037dd08868de46459863bc65c7c9a79` |

在 Windows 對 `ShieldDesk.exe` 按右鍵，選「內容」的「數位簽章」，可以看到簽署人珍奶。指紋不同就不是這裡發布的檔案。

## 會連線的服務

- `github.com`：檢查與下載更新
- `security.cloudflare-dns.com`：查詢網站名稱是否在惡意名單上，訊息檢查只送出連結的網站名稱
- `hash.cymru.com`：只送出下載的程式的 SHA-1 指紋，可以關閉
- `api.pwnedpasswords.com`：只送出密碼 SHA-1 雜湊的前 5 個字元

## 授權

[MIT License](LICENSE)
