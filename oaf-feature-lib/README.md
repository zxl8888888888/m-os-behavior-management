# OAF 全量特征库（oaf-feature-lib）

基于 [destan19/OpenAppFilter](https://github.com/destan19/OpenAppFilter) 的 `feature.bin` v4.0 格式，自建的 OpenWrt 应用过滤特征库。目标是尽可能完整地覆盖**国内与国外知名网站、App、游戏、流媒体、电商、支付、AI、邮箱**等。

当前版本：**26.12.08**（887 个应用 / 1466 条域名规则 / 16 个分类）

> 本项目只使用域名（SNI / HTTP Host / DNS）做应用识别，不包含官方付费库的私有 DPI 载荷特征。适合个人自用、家庭家长控制与学习研究。

---

## 1. 成果文件

| 文件 | 说明 |
| --- | --- |
| `dist/feature.bin` | 可直接替换 `/etc/fwxd/feature.bin` 的加密特征库（OAF 7.x，v4.0） |
| `dist/feature.txt` | 解密后的明文，便于审阅、diff、二次修改 |
| `dist/apps.csv` | 全部应用/域名清单（Excel 可打开） |
| `dist/coverage.md` | 分类覆盖统计 |
| `dist/manifest.json` | 版本、大小、SHA256、CRC32、nonce、应用/规则数量 |
| `dist/install.sh` | 在路由器上执行的一键替换脚本（含备份） |
| `docs/import-official.md` | 官方 v3.0/v4.0 特征库的区别、导入与转换说明 |

> `/tmp/feature_info.json` 由 OAF 启动时自动生成，用于在 LuCI 显示版本与应用数量。

覆盖概况：

| 分类 | 应用数 | 规则数 | 代表应用 |
| --- | ---: | ---: | --- |
| 聊天（1） | 43 | 130 | 微信、QQ、Telegram、WhatsApp、Facebook、X、Discord、LINE |
| 游戏（2） | 79 | 168 | 王者荣耀、原神、Steam、Epic、PSN、Xbox、Roblox、Supercell |
| 视频（3） | 71 | 146 | 抖音、快手、B站、爱奇艺、腾讯视频、YouTube、Netflix、TikTok |
| 购物（4） | 64 | 138 | 淘宝/天猫、京东、拼多多、Amazon、eBay、Temu、SHEIN、Shopee |
| 音乐（5） | 32 | 43 | 网易云、QQ音乐、酷狗、Spotify、Apple Music、SoundCloud |
| 招聘（6） | 22 | 34 | BOSS直聘、智联、领英、Indeed、Upwork、Fiverr |
| 下载（7） | 55 | 86 | 迅雷、App Store、Google Play、百度网盘、阿里云盘、Dropbox |
| 常用网站（8） | 131 | 213 | 百度、Google、Bing、GitHub、Wikipedia、微软、苹果、AWS |
| 教育（9） | 43 | 54 | 学而思、作业帮、中国大学MOOC、Coursera、Duolingo、知网 |
| 生活（10） | 81 | 108 | 美团、饿了么、携程、12306、高德、滴滴、DoorDash、Airbnb |
| 工具（11） | 74 | 93 | WPS、腾讯文档、Notion、Figma、Zoom、Docker、VPN、输入法 |
| 新闻资讯（12） | 43 | 53 | 今日头条、澎湃、36氪、CNN、NYT、Reuters、BBC、The Verge |
| 成人内容（13） | 16 | 25 | Pornhub、XVideos、xHamster、OnlyFans 等（家长控制用） |
| 金融（14） | 84 | 103 | 支付宝、微信支付、各大银行、东方财富、PayPal、Binance |
| AI应用（15） | 36 | 49 | ChatGPT、Claude、Gemini、DeepSeek、豆包、Kimi、通义、Sora |
| 邮箱（16） | 13 | 23 | Gmail、Outlook、QQ邮箱、网易邮箱、Proton Mail |

完整清单见 [`dist/apps.csv`](dist/apps.csv)。

---

## 2. 它是怎么工作的

### 2.1 feature.bin 容器格式

`feature.bin` 是加密后的文本库，头部 24 字节（小端）：

```
0   4   "FWXB"
4   1   格式版本 = 1
5   1   算法 = 1（XTEA-CTR）
6   2   头部长度 = 24
8   4   明文长度
12  4   明文 CRC32
16  8   nonce（XTEA-CTR 初始计数器）
24  N   密文
```

密钥与算法与 `open-app-filter/src/fwx_feature.c` 完全一致。明文是 UTF-8 文本：

```
#version 26.12.08
#format v4.0
#type 0
#free 1
#class chat 1 聊天
1001~QQ:[tcp;;;qq.com;;,tcp;;;qqmail.com;;,tcp;;;qpic.cn;;]
```

### 2.2 规则字段

每条特征 6 个字段，分号分隔：

```
proto;sport;dport;host;request;dict
```

本库只生成 host 规则：

```
tcp;;;qq.com;;
```

含义：TCP、任意源端口、任意目的端口、host 中包含子串 `qq.com`、无 request/dict 限制。

### 2.3 内核如何匹配

OAF 对 TLS SNI、HTTP Host 建立 Aho-Corasick 自动机做**子串匹配**；如果 SNI/Host 没命中，还会用该流关联的 DNS 查询域名再匹配一次（不受 proto/端口限制）。

因此：

- `qq.com` 会匹配 `qq.com`、`www.qq.com`、`mail.qq.com` 等。
- 同一结束位置上，**更长/更具体的后缀规则优先**。例如 `v.qq.com` 与 `qq.com` 同时命中时，内核当前节点是 `v.qq.com`，先返回腾讯视频，不会返回 QQ。
- `music.163.com` 同理优先于 `163.com`。
- `qqmusic.qq.com` 可能在 `qq.com` 之前先命中 `qqmusic`，返回 QQ音乐。

这套“最长后缀优先”的机制让我们可以同时保留父域名和子品牌：

```
qq.com        -> QQ
v.qq.com      -> 腾讯视频
y.qq.com      -> QQ音乐
weixin.qq.com -> 微信
mail.qq.com   -> QQ邮箱
```

### 2.4 我们刻意避开的短规则

子串匹配不是域名后缀匹配，`x.com`、`t.co`、`le.com`、`hp.com`、`ke.com` 这类短串会误伤大量无关域名：

- `t.co` 会出现在 `lyft.com`、`avast.com` 等所有 `t.com` 结尾的域名里；
- `x.com` 会出现在 `netflix.com`、`box.com`、`linux.com` 里；
- `le.com` 会出现在 `apple.com`、`google.com` 里；
- `hp.com` 会命中 `php.com`；
- `ke.com` 会命中 `like.com`。

所以本库没有使用这些规则，而改用 `www.x.com`、`www.hp.com`、`www.ke.com`、`v.6.cn` 等更具体的写法。`tools/build.py` 还会自动检查跨应用的“前缀抢占”，例如 A 规则是 B 规则的前缀且结束更早，就会给出警告。

---

## 3. 安装到 OpenWrt

以下命令默认在路由器上执行（SSH）。请确认已安装 OAF 7.x，且 `/usr/bin/oafd` 存在。

### 3.1 一键脚本（推荐）

把 `dist/feature.bin` 和 `dist/install.sh` 上传到路由器同一目录：

```sh
scp dist/feature.bin dist/install.sh root@192.168.1.1:/tmp/oaf/
ssh root@192.168.1.1
cd /tmp/oaf
sh install.sh
```

脚本会：

1. 停止 `appfilter` 服务；
2. 把原 `/etc/fwxd/feature.bin` 备份为 `/etc/fwxd/feature.bin.orig.YYYYmmdd-HHMMSS`；
3. 覆盖 `/etc/fwxd/feature.bin` 和 `feature.bin.bak`；
4. 清理缓存；
5. 启动服务。

### 3.2 手动安装

```sh
/etc/init.d/appfilter stop

# 备份原库
cp -f /etc/fwxd/feature.bin /etc/fwxd/feature.bin.orig.$(date +%Y%m%d-%H%M%S)

# 替换（两份都换，避免 daemon 回滚到旧库）
cp -f /tmp/oaf/feature.bin /etc/fwxd/feature.bin
cp -f /tmp/oaf/feature.bin /etc/fwxd/feature.bin.bak

chmod 644 /etc/fwxd/feature.bin /etc/fwxd/feature.bin.bak
rm -f /etc/fwxd/feature_list.json /tmp/feature_info.json

/etc/init.d/appfilter start
```

### 3.3 确认生效

LuCI：**服务 → OpenAppFilter → 特征库**，应看到：

- 版本：`26.12.08`
- 应用数量：`887`
- 格式：`v4.0`

或者命令行：

```sh
cat /tmp/feature_info.json
# {"version":"26.12.08","type":0,"free":1,"app_count":887,"format":"v4.0"}

tail -n 30 /tmp/log/fwxd.log
# 应包含 "reload feature success" / "load ... features to kernel"
```

### 3.4 回滚

```sh
/etc/init.d/appfilter stop
ls -t /etc/fwxd/feature.bin.orig.* | head -1
cp -f /etc/fwxd/feature.bin.orig.<时间戳> /etc/fwxd/feature.bin
cp -f /etc/fwxd/feature.bin /etc/fwxd/feature.bin.bak
chmod 644 /etc/fwxd/feature.bin /etc/fwxd/feature.bin.bak
rm -f /etc/fwxd/feature_list.json /tmp/feature_info.json
/etc/init.d/appfilter start
```

> 注意：OAF 的“在线升级特征库”会覆盖 `/etc/fwxd/feature.bin`。如果不想被覆盖，请在 LuCI 中不要手动执行在线升级，或升级后重新运行本安装脚本。

---

## 4. 验证

### 4.1 Python 校验 + 匹配回归

```sh
python3 tools/verify.py
```

输出示例：

```
🔓 解密成功：明文 45883 字节 ...
📚 解析结果：16 个分类，887 个应用，1466 条规则，版本 26.12.08
✅ 结构校验通过
🧪 匹配样例：591/591 通过
```

查询单个域名：

```sh
python3 tools/verify.py --host v.qq.com
# 🔎 v.qq.com -> 腾讯视频（appid=3516，命中规则 'v.qq.com'）
```

### 4.2 C 语言解密互操作

用从 `fwx_feature.c` 抽取的同一套 XTEA/CRC/头部逻辑校验生成的 bin：

```sh
cc -O2 -o tests/feature_check tests/feature_check.c
./tests/feature_check dist/feature.bin
```

应输出 `crc=... expected=... OK`。

### 4.3 构建时自检

`tools/build.py` 在写出 `feature.bin` 后会立即解密并比对明文、重新解析，任何不一致都会中止。

---

## 5. 二次开发

### 5.1 目录

```
oaf-feature-lib/
├── data/                 # 源数据，一行一个应用
│   ├── 01-chat.txt
│   ├── 02-game.txt
│   └── ...
├── tools/
│   ├── oaf_feature.py    # 格式/加解密/校验/匹配模拟
│   ├── build.py          # 生成 dist/
│   ├── verify.py         # 校验 + 回归样例
│   └── convert_v3.py     # 官方 v3.0 feature.cfg -> v4.0 feature.bin
├── dist/                 # 生成物
├── tests/
│   ├── samples.txt       # host|期望 appid
│   └── feature_check.c   # C 互操作校验
├── docs/
│   └── import-official.md
├── Makefile
└── README.md
```

### 5.2 数据语法

```text
@class|分类ID|分类key|分类名
appid|应用名|域名1,域名2,...
```

示例：

```text
@class|1|chat|聊天
1001|QQ|qq.com,qqmail.com,qpic.cn
```

约束：

| 项目 | 限制 |
| --- | --- |
| 分类数 | ≤ 16 |
| 分类 ID | 1..16，且 appid/1000 必须等于分类 ID |
| 应用总数 | ≤ 1024 |
| 单个应用规则数 | ≤ 16 |
| 单条 host | ≤ 31 字节（内核 `host_url[32]`） |
| 单条特征文本 | ≤ 127 字节 |
| 单应用整行 | ≤ 799 字节 |
| appid | `分类ID*1000 + 1..999`，全局唯一 |
| 应用名 | ≤ 63 字节，不能含 `: ~ [ ] ; , #` |
| 分类名 | ≤ 31 字节，不能含空格 |
| 域名 | 小写字母/数字/`.`/`-`，至少包含一个 `.` |

### 5.3 新增应用

1. 在对应 `data/xx-*.txt` 末尾加一行，选一个该分类未占用的 appid（例如 8xxx 段选 8601）；
2. 填 1~16 个域名（尽量写完整注册域，不要写 `com`、`app` 这种过于宽泛的串）；
3. 重新构建并验证：

```sh
python3 tools/build.py --version 26.12.09
python3 tools/verify.py
```

4. 若 `build.py` 报“host 规则被多个应用占用”，说明域名冲突，需要合并应用或改用更具体的子域。

### 5.4 应用 ID 与图标

为了兼容官方图标包，本项目尽量沿用了官方免费库中已有应用的 appid（如微信 1002、抖音 3001、淘宝 4001、GitHub 8087）。新增应用使用官方未占用的号段（如 1500+、2500+、3500+、4500+、5500+、6500+、7500+、8500+、9500+、10500+、11500+、12500+、13500+、14500+、15500+、16500+）。

因此：

- 官方图标包里已有的应用，图标正常；
- 新增应用默认显示 `default.png`；
- 如果出现图标错位，可删除 `/www/luci-static/resources/oaf/app_icons/` 后重启 LuCI，或按 `appid.png` 放入自己的图标。

### 5.5 关于 custom_feature.cfg

OAF 还支持 `/etc/fwxd/custom_feature.cfg`（自定义特征库）作为补充，但它有额外限制：

- 每个应用只能 16 条特征，每条特征只能一个域名；
- appid 只能使用 `分类ID*1000 + 900..999`；
- 只能使用当前基础特征库里已有的分类；
- 不适合承载 800+ 应用的完整库。

所以本项目生成的是完整 `feature.bin`，不生成 `custom_feature.cfg`。如果你只想补几条规则，可以在 LuCI 的“特征库 → 自定义特征库”里手工添加，或参考 `open-app-filter/src/fwx_custom_feature.c` 的 JSON 格式自行生成。

---

## 6. 官方 v3.0 / v4.0 特征库怎么导入

你从官方下载的 `feature3.0_cn_*.bin` 通常是 **tar.gz 包**，里面是纯文本 `feature.cfg`（`#format v3.0`）+ `app_icons/`，适用于 **OAF 3.x / 5.x / 6.x**，不是 OAF 7.x 的 `feature.bin`。

- **OAF 6.x 及更老**：在 LuCI 的“特征库/应用特征”页直接上传这个 `.bin`；页面会自动解压、校验 `v3.0`、复制到 `/etc/appfilter/feature.cfg` 并重载 daemon。手动方式见文档。
- **OAF 7.x**：只认 `/etc/fwxd/feature.bin`（`FWXB` + `#format v4.0`），不能直接导入 v3.0 包。可以：
  1. 用官方 v4.0 免费包（解压后是 `feature.bin`）；或
  2. 用本仓库主库 `dist/feature.bin`；或
  3. 用 `tools/convert_v3.py` 把官方 v3.0 转成 v4.0：

```sh
python3 tools/convert_v3.py /path/to/feature3.0_cn_20260410-free.bin
python3 tools/verify.py --bin dist/feature_official_v3_to_v4.bin --compat --no-samples
```

转换器会改 `#format`、把 `1002 微信:` 改成 `1002~微信:`、合并重复 appid、把通配符 host 转成 v4.0 正则，并保留官方 DPI 载荷字段。本次用官方 v3.0 免费包实测得到 304 个应用 / 445 条特征。

完整对比和两种版本的导入命令见 [`docs/import-official.md`](docs/import-official.md)。

---

## 7. 已知限制

1. **只做域名识别**：不包含官方付费库的 DPI 载荷特征。纯 IP 直连、无 SNI 的 App、UDP 游戏流量可能识别不到或识别不全。
2. **QUIC / ECH / DoH**：内核可以用 QUIC SNI 和 DNS 兜底，但 ECH（加密 ClientHello）和 DoH（DNS over HTTPS）会绕过域名识别。
3. **CDN 共享**：很多 App 共用 `alicdn.com`、`qcloud.com`、`cloudfront.net` 等 CDN，按域名只能归到某一个应用，可能不完全准确。
4. **子串匹配的天然误伤**：本库已尽量使用完整域名，但极端情况下 `qq.com` 也会匹配 `xqq.com`。如果发现误杀，删除对应规则或用更具体的子域。
5. **host 上限 31 字节**：超过 31 字符的长 CDN 域名无法写入；本库只保留短域名/主域。
6. **单应用 16 条规则**：大型应用（如 Google、Microsoft）只保留最有代表性的域名，未穷举所有子域。
7. **在线升级覆盖**：OAF 的在线特征库升级会覆盖本文件，需要重新安装。
8. **成人内容分类**：仅用于家长控制/自用，请遵守所在地法律法规。

---

## 8. 合规与免责声明

- 本项目的构建脚本、格式实现与文档为原创，代码采用 MIT 协议（见 `LICENSE`）。
- `feature.bin` 的容器格式、XTEA 密钥、字段语义来自 GPL-2.0 的 [OpenAppFilter](https://github.com/destan19/OpenAppFilter) 源码；OAF 本身遵循其 GPL-2.0 协议。
- 应用名称、商标、图标归各自公司所有；本项目仅用于技术识别，不代表任何官方 affiliation。
- 应用 ID 与部分中文名称沿用官方免费库，以便与官方图标/UI 兼容；域名清单由公开信息整理并大量扩充，**未包含官方付费库的私有 DPI 载荷特征**。
- 本项目按“现状”提供，不保证识别率、不保证不误杀；请在部署前备份，并在自己的网络环境中验证。
- 请勿将本项目用于商业分发或绕过法律法规的用途。

---

## 9. 常见问题

**Q：替换后特征库页面还是旧版本？**  
A：清理 `/etc/fwxd/feature_list.json`、`/tmp/feature_info.json`，并重启 `appfilter`；浏览器强制刷新 LuCI。

**Q：重启后 OAF 起不来 / 无法上网？**  
A：先回滚 `feature.bin.orig.*`。检查 `/tmp/log/fwxd.log` 是否有 `Failed to decrypt feature file`；确认文件权限 644、传输没有损坏（`sha256sum` 对比 `manifest.json`）。

**Q：为什么某 App 没被识别？**  
A：它可能使用 IP 直连、UDP、ECH/DoH，或域名不在库中。用 `python3 tools/verify.py --host <域名>` 检查；没有就按第 5 节添加。

**Q：为什么两个 App 域名冲突？**  
A：`build.py` 会报错。合并成一个大类应用，或只保留更具体的子域。

**Q：可以只屏蔽某一类吗？**  
A：OAF 的过滤规则是按应用/分类选择的。本库把应用分到 16 类，方便在 LuCI 里按类勾选；具体以 OAF 当前版本的 UI 为准。

**Q：能商用吗？**  
A：代码 MIT；数据/商标与 OAF 官方库的使用请自行评估授权。默认仅建议个人自用。

---

## 10. 更新记录

- **26.12.08**：首个全量版本。16 分类、887 应用、1466 条域名规则；覆盖国内主流 App 与国外社交/视频/电商/游戏/AI/金融/邮箱；通过 591 条域名匹配回归与 C 解密互操作校验。
