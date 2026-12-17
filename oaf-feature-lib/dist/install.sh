#!/bin/sh
# OAF feature.bin 一键替换脚本（在 OpenWrt 路由器上运行）
set -eu

DIR=$(cd "$(dirname "$0")" && pwd)
SRC="$DIR/feature.bin"

if [ ! -f "$SRC" ]; then
    echo "错误：找不到 $SRC" >&2
    exit 1
fi
if [ ! -d /etc/fwxd ]; then
    echo "错误：/etc/fwxd 不存在，请先安装 OpenAppFilter (OAF)" >&2
    exit 1
fi

TS=$(date +%Y%m%d-%H%M%S)
if [ -f /etc/fwxd/feature.bin ]; then
    cp -f /etc/fwxd/feature.bin "/etc/fwxd/feature.bin.orig.$TS"
    echo "已备份原特征库：/etc/fwxd/feature.bin.orig.$TS"
fi

if [ -x /etc/init.d/appfilter ]; then
    /etc/init.d/appfilter stop >/dev/null 2>&1 || true
fi

cp -f "$SRC" /etc/fwxd/feature.bin
cp -f "$SRC" /etc/fwxd/feature.bin.bak
chmod 644 /etc/fwxd/feature.bin /etc/fwxd/feature.bin.bak

rm -f /etc/fwxd/feature_list.json /tmp/feature_info.json /tmp/feature.bin /tmp/feature_upgrade.status

if [ -x /etc/init.d/appfilter ]; then
    /etc/init.d/appfilter start
else
    echo "未找到 /etc/init.d/appfilter，请手动重启 OAF 服务" >&2
fi

sleep 1
echo "---- 当前特征库信息 ----"
cat /tmp/feature_info.json 2>/dev/null || echo "（/tmp/feature_info.json 尚未生成，请查看 LuCI 或 /tmp/log/fwxd.log）"
echo
echo "安装完成。回滚请使用：cp /etc/fwxd/feature.bin.orig.$TS /etc/fwxd/feature.bin"
