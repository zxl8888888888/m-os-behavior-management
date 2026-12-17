# M-OS 行为管理（OpenAppFilter + M-OS 特征库）

本仓库单独保存 M-OS 行为管理相关的两份源码，便于独立维护、审阅和构建：

| 目录 | 内容 |
| --- | --- |
| [`OpenAppFilter/`](OpenAppFilter/) | appfilter 用户态、luci-app-oaf 界面、kmod-oaf 内核模块（本地集成版 7.0.3-r10 / LuCI 7.0-r9 / kmod 6.18.60-r9） |
| [`oaf-feature-lib/`](oaf-feature-lib/) | M-OS 自建 OAF 特征库源码、数据与构建工具（当前 26.12.08，887 应用 / 1466 条域名规则 / 16 分类） |

## OpenAppFilter

`OpenAppFilter/` 为 M-OS 固件使用的本地源码集合：

- `open-app-filter/`：`appfilter` 用户态，包含 `oafd`、`rule_manager`、`hnat.sh`
- `luci-app-oaf/`：LuCI 界面
- `oaf/`：`kmod-oaf` 内核模块

相对上游的主要改动：

- 用无 curl 的占位实现替代在线特征库升级
- `fwx_ubus.c` 增加 `import_feature` API，用于导入特征库
- 无有效特征库时以空库启动，等待导入
- 使用 `state->in` / `lan_dev` 指针修复 6.18 内核 FORWARD 方向记录
- 内置 SQLite amalgamation，不依赖 feed 的 `libsqlite3`
- `appfilter` 包不内置 `feature.bin`，特征库独立分发

构建方式与 OpenWrt / PonWrt 的 package 构建一致；将本目录作为 `package/OpenAppFilter` 放入固件构建树即可。

## M-OS 特征库

`oaf-feature-lib/` 是特征库源码仓库：

- `data/*.txt`：16 个分类的源数据
- `tools/build.py`：生成 `dist/feature.bin`
- `tools/verify.py`：校验格式、分类、域名与样本
- `tools/convert_v3.py`：官方 v3.0 转 v4.0
- `tests/feature_check.c`：C 解密/格式互操作校验
- `dist/feature.bin`：当前可用的 v4.0 加密特征库
- `dist/apps.csv`、`coverage.md`、`manifest.json`：清单和校验信息

常用命令：

```sh
cd oaf-feature-lib

# 生成 dist/feature.bin
make build

# 校验特征库
make verify

# C 解密互操作校验（需要本机 C 编译器）
make c-check

# 全部校验
make check
```

当前版本：**26.12.08**，887 个应用、1466 条域名规则、16 个分类。

> 特征库仅用于域名/SNI/HTTP Host 识别，不包含 OpenAppFilter 官方付费库的私有 DPI 载荷特征。应用名称和商标归各自权利人所有。

## 许可

- OpenAppFilter 相关源码遵循其原有的 GPL-2.0 许可及各自文件头部声明。
- `oaf-feature-lib/` 的构建代码和文档采用 MIT 许可，详见 [`oaf-feature-lib/LICENSE`](oaf-feature-lib/LICENSE)；数据说明和免责声明见其 README。
