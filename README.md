# AntunesQishuiTweak

给 iOS 音乐播放器 Antunes（`Anyu1014/Antunes`）用的汽水音乐听歌时长同步插件。注入后，在 Antunes 里听的歌会按汽水音乐官方接口上报听歌时长：

- 播放歌曲达到有效时长后，自动同步到汽水音乐听歌时长（汽水按周结算，官方统计会有延迟）
- 不用额外登录，插件直接用 Antunes 里已经登录的汽水账号
- 按「歌名 + 歌手」在汽水搜索匹配曲目（本地缓存，同一首歌只搜一次）

## 功能

- 仅汽水音乐：暂停 / 切歌 / 播完自动结算上报；网络不好或签名机暂时不可用时先存待补，之后自动补报，不丢时长
- 签名机地址与 token 自动拉取（复用 `AuqarX/coda-duration-tweak` 的 `signer-url.txt`，先取最新 commit SHA 的不可变路径，国内免 VPN 兜底）；Cookie 不会发给签名服务
- 简易日志：只看同步结果；关掉简易日志可看详细日志；日志页顶部可按「全部 / 汽水 / 异常」筛选，复制时可选当前筛选或全部日志
- 面板：任意页面**双指轻点**或**双指长按（0.8s）**打开「汽水听歌同步」面板；可开关汽水同步、查看/保存/刷新签名机地址与 token、进入日志页

## 怎么用

1. 把 `AntunesQishuiTweak.dylib` 注入 Antunes 的 IPA，整包重签后安装（Feather、ESign 等签名工具选 dylib 一起签即可）。
2. 每次注入都用**同一个签名证书**重签，登录状态（Keychain 里的汽水账号）会保留，不用重新登录；换证书则要在 Antunes 里重新登录汽水音乐。
3. 打开 Antunes，确认汽水音乐账号已登录。
4. 登录汽水并打开汽水时长开关后，签名服务地址与 token 会自动填入，不用手动填；未登录或开关关时汽水时长先存待补，登录并打开开关后自动补报。
5. 正常听歌即可，时长会自动同步。
6. 想看同步情况或开关：任意页面**双指轻点 / 双指长按**打开面板；点「查看日志」进日志页，可切简易/详细、一键复制。

## 注意事项

- 汽水的时长请求需要动态签名（`x-helios` / `x-medusa`）。面板里可以看到当前签名机地址，也可以点「刷新地址」手动拉取最新地址；签名机只签 `song-tab` / `action` / `mcheck` 路径，搜索曲目时的签名走 Antunes 内置默认签名器，Cookie 不出手机。
- 汽水时长按周结算：插件实时上报，官方周统计更新有延迟，先看汽水 App「最近播放」有没有出现，再等周结算对数。日志里会节流打印 `music_wall` 的官方总时长，方便看数字涨没涨。
- 凭据读取位置（只读，凭证值绝不进日志）：
  - 主存储：Antunes Keychain `service=com.antunes.extraplatforms`、`account=saved-extra-accounts.v1`，按 `UserDefaults` 的 `antunes.extraplatforms.activeID.v1` 优先匹配激活的汽水账号，否则取第一条含 `sessionid`/`cookie` 的汽水记录；
  - 兜底：Antunes Keychain `service=com.antunes.music-accounts`、`account=qishui.session.v1`（兼容 `UserDefaults.standard` 同名 key）。
- 插件所有 `NSUserDefaults` key 均以 `aqt.` 开头，类名均以 `AQT` 开头，不与其他插件冲突。
- 日志里不包含账号凭证，可以放心复制发出来排查问题。

## 构建

无 Mac 时走 GitHub Actions：推 `main`（改动 `src/**` 或 workflow）或手动跑 `Build dylib` workflow，自动编译并发布 Release（版本号取源码里的 `AQTVersion`）。产物为 arm64、iOS 16+，Release 附件为 `AntunesQishuiTweak.dylib`。

有 Mac 时 `make` 即可。
