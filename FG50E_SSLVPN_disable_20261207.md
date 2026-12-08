# FG50E-Home SSL-VPN 停用/開啟操作手冊

日期:2026-12-07(Hermes 執行,依 Roger 指示)

## 一、做了什麼(停用方式)

FortiOS **6.2.17 沒有 SSL-VPN 總開關**(7.x 才有 `status disable`),採官方等效做法:

| # | 動作 | 內容 |
|---|------|------|
| 1 | 新增 local-in 政策 id 6 | **deny** wan1 → 本身 tcp/443(HTTPS)= 對外 SSL-VPN 入口關閉,任何人(含掃描 bot)連 portal 網頁都連不到 |
| 2 | 保留不动 | `vpn ssl settings`、portal、SSL-VPN 使用者帳號、ssl.root 轉發政策全部原樣 |
| 3 | 不受影響 | IPSec 兩條(Hauman 站對站、IPSec-client 手機)完全獨立,照常通;lan 管理(443/9443/ssh)不受影響 |

查驗指令(讀):
```
show firewall local-in-policy
```
應看到 `edit 6`(intf wan1 / service HTTPS / 無 action 行 = 預設 deny)。

## 二、以後要重新開啟(一行回滾)

SSH 登入(與管理同管道):
```
ssh hermes@10.3.3.254 -p 2222
```
或 GUI → 左上角 >_ 圖標開 CLI。輸入:
```
config firewall local-in-policy
    delete 6
end
```
驗證:
```
show firewall local-in-policy | grep edit
```
看到清單裡**沒有 edit 6** 即恢復;再用瀏覽器連 `https://<家裡Public IP>/`(或 FortiClient 直接試 SSL-VPN 協定)應出現登入入口頁。

> 直接跟 Hermes 說「把 FG 的 SSL VPN 打開」,我會執行+驗證,同上。

## 三、驗證生效的自然觀察窗

FG 每日報告(09:30)的 `SSLVPN登入失敗` 列:12-03 洪水日曾達 1,852 次/4 小時;
停用後**隔日應趨近 0**(bot 已經連不上 portal,不可能再產生登入失敗事件)。若明日仍見大量 SSL VPN 事件,代表有繞道來源,再回報處理。

## 四、注意事項

- 若之後想**連 IPSec 也調**,那是另外的物件(`vpn ipsec phase1-interface`:Hauman、IPSec-client),與本次改動無關。
- 升級到 FortiOS 7.x 後才會有原生一鍵開關(`config vpn ssl settings → set status disable`),屆時可改用正規做法,並在升級後刪除這條 local-in id 6(7.x 編號可能不同,升級檢查清單我會加)。
- 本次改動可完整列舉:`config firewall local-in-policy show` 內 id 6 一筆,其餘配置零更動(設定備份 23:05 每日照常,如需比對:G 碟 FG 設定備份)。
