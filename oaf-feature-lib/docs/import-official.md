# 官方特征库怎么导入？v3.0 与 v4.0 的区别

你下载的 `feature3.0_cn_26.04.10/feature3.0_cn_20260410-free.bin` **不是** OAF 7.x 的 `feature.bin`，而是一个 **tar.gz 包**，里面是：

```
feature.cfg        # 纯文本，#format v3.0
app_icons/         # 506 个应用图标
```

用 `file` 看是 gzip，用 `tar -tzf` 可以看到 `feature.cfg`。它对应的是 **OAF 3.x / 5.x / 6.x** 的旧格式；OAF 7.x 已经改成加密的 `feature.bin`（`#format v4.0`）。

## 1. 先确认你的 OAF 版本

| 检查项 | OAF 7.x | OAF 3.x / 5.x / 6.x |
| --- | --- | --- |
| 特征文件 | `/etc/fwxd/feature.bin` | `/etc/appfilter/feature.cfg` |
| 文件头 | `FWXB`（加密二进制） | `#version ...` / `#format v3.0`（纯文本） |
| 在线包内部 | `feature.bin` | `feature.cfg` + `app_icons/` |
| LuCI 特征库页 | 只有在线升级 + 自定义特征库，没有本地上传 | 有“上传/升级”入口 |

命令确认：

```sh
ls -l /etc/fwxd/feature.bin 2>/dev/null
ls -l /etc/appfilter/feature.cfg 2>/dev/null
head -c 4 /etc/fwxd/feature.bin 2>/dev/null; echo
head -3 /etc/appfilter/feature.cfg 2>/dev/null
opkg list-installed | grep -E 'luci-app-oaf|open-app-filter|^oaf'
```

## 2. 如果官方 App 是 OAF 6.x（或 3.x/5.x）：直接上传 .bin

官方 v3.0 的 `.bin` 就是给这个入口用的，**不要解压后再传**：

1. LuCI → **服务 → OpenAppFilter → 特征库 / 应用特征**；
2. 找到“上传/升级”按钮（不同版本文字略有差异）；
3. 选择 `feature3.0_cn_20260410-free.bin` 上传；
4. 页面会自动：
   - 解压到 `/tmp/upload/`；
   - 校验 `#format v3.0`；
   - 把 `feature.cfg` 复制到 `/etc/appfilter/feature.cfg`；
   - 把 `app_icons/` 复制到 `/www/luci-static/resources/app_icons/`；
   - `killall -SIGUSR1 oafd` 让 daemon 重载；
5. 刷新 LuCI，确认应用数/版本变化。

手动方式（上传页不可用时）：

```sh
# 备份
cp /etc/appfilter/feature.cfg /etc/appfilter/feature.cfg.bak

# 解压官方包
mkdir -p /tmp/feat3
tar -zxvf feature3.0_cn_20260410-free.bin -C /tmp/feat3

# 替换
cp /tmp/feat3/feature.cfg /etc/appfilter/feature.cfg
chmod 644 /etc/appfilter/feature.cfg

# 图标（OAF 6.x 路径）
mkdir -p /www/luci-static/resources/app_icons
cp /tmp/feat3/app_icons/*.png /www/luci-static/resources/app_icons/

# 重启服务
/etc/init.d/appfilter restart
# 或只让 daemon 重载：
killall -SIGUSR1 oafd
```

验证：

```sh
head -2 /etc/appfilter/feature.cfg
# #version v26.4.10
# #format v3.0
```

> 注意：官方 v3.0 包是 311 个应用、11 个分类，没有 YouTube/Netflix/Telegram 等国际应用；它包含官方私有 DPI 载荷特征。

## 3. 如果官方 App 是 OAF 7.x：不能直接导入 v3.0 包

OAF 7.x 的 daemon 只读 `/etc/fwxd/feature.bin`，要求：

- 文件头 `FWXB`；
- `#format v4.0`；
- XTEA-CTR 加密 + CRC32。

官方 v3.0 的 `feature.cfg` 是明文，且格式是 `#format v3.0`，直接放进 7.x 会：

- 解密失败（不是 FWXB）→ daemon 回滚到 `feature.bin.bak`；
- 或者即使绕过，`#format v3.0` 也会被 `fwx_feature_validate_candidate` 拒绝。

### 方案 A：用 OAF 7.x 的官方 v4.0 包

官方在线列表里 7.x 的免费包类似：

```
feature4.0_cn_26.09.10_lite.bin
```

它解压后是 `feature.bin`（FWXB，v4.0）+ `app_icons/`。如果你要的是“官方库”，应该下载 4.0 版本，而不是 3.0 版本。

### 方案 B：把 v3.0 转成 v4.0

本仓库带了转换器：

```sh
python3 tools/convert_v3.py /path/to/feature3.0_cn_20260410-free.bin
```

它会：

- 读取 tar.gz 里的 `feature.cfg`；
- 把 `#format v3.0` 改成 `v4.0`；
- 把 `1002 微信:[...]` 改成 `1002~微信:[...]`；
- 合并官方文件里重复的 appid；
- 把 `x19.*.netease.com` 这类通配符转成 v4.0 支持的 `^x19\..*\.netease\.com$`；
- 保留官方 DPI 载荷字段（`dict`/`request` 等）；
- 用与 OAF 相同的 XTEA-CTR 加密并写 CRC32。

输出：

```
dist/feature_official_v3_to_v4.bin
dist/feature_official_v3_to_v4.txt
```

本次用你的文件实际转换结果：

- 分类：11
- 应用：304（官方原文件 311 个，合并了 7 个重复 appid）
- 特征：445
- 体积：约 15KB

校验：

```sh
python3 tools/verify.py --bin dist/feature_official_v3_to_v4.bin --compat --no-samples
# ✅ 结构校验通过
```

安装到 7.x：

```sh
/etc/init.d/appfilter stop
cp -f /etc/fwxd/feature.bin /etc/fwxd/feature.bin.orig.$(date +%Y%m%d-%H%M%S)
cp -f dist/feature_official_v3_to_v4.bin /etc/fwxd/feature.bin
cp -f dist/feature_official_v3_to_v4.bin /etc/fwxd/feature.bin.bak
chmod 644 /etc/fwxd/feature.bin /etc/fwxd/feature.bin.bak
rm -f /etc/fwxd/feature_list.json /tmp/feature_info.json
/etc/init.d/appfilter start
```

> 这个转换结果只包含官方 v3.0 的 304 个国内应用，没有国际应用。要“国内外全量”，用本仓库主库 `dist/feature.bin`（887 应用 / 1466 域名规则）。

## 4. 本仓库主库能不能导入官方 v6 的上传页？

不能直接导入。主库是 v4.0 加密 `feature.bin`，而 v6 上传页要求 tar.gz 内的 `feature.cfg`（v3.0）。两者不是同一个格式。

如果必须在 v6 上用本仓库的全量库，需要做 **v4.0 → v3.0** 的导出/重打包；v6 还有额外限制（应用名不能带空格、UI 分类机制不同、旧内核字段限制），不能简单改后缀。建议：

1. 升级到 OAF 7.x，直接用主库 `feature.bin`；或
2. 在 v6 上继续用官方 v3.0 库；或
3. 只把少量应用按 v3.0 格式手工写进 `/etc/appfilter/feature.cfg`。

## 5. 对比：官方 v3.0 免费库 vs 本仓库

| 项目 | 官方 v3.0 免费 | 本仓库 v4.0 |
| --- | --- | --- |
| 容器 | tar.gz 包内 `feature.cfg` | 单个加密 `feature.bin` |
| 格式 | `#format v3.0`（明文） | `#format v4.0`（FWXB/XTEA） |
| 适用 | OAF 3.x/5.x/6.x | OAF 7.x |
| 应用数 | 311（去重 304） | 887 |
| 分类 | 11 | 16 |
| 国际应用 | 基本没有 | 有 |
| 识别方式 | host + 端口 + 私有 DPI 载荷 | host 域名（SNI/Host/DNS） |
| 域名规则 | 约 368 条 host | 1466 条 |
| 导入方式 | LuCI 上传 / 复制 cfg | 替换 feature.bin |

## 6. 一句话总结

- **官方 v3.0 的 `.bin`**：OAF 6.x 及更老版本，直接在 LuCI 特征库页上传；OAF 7.x 不能直接用，需要 `tools/convert_v3.py` 转成 v4.0。
- **本仓库的 `.bin`**：OAF 7.x 的加密 `feature.bin`，替换 `/etc/fwxd/feature.bin` 使用；不能上传到 v6 的旧上传页。
