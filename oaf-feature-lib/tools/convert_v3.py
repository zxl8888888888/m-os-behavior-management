#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把官方 OAF v3.0 的 feature.cfg 转换成 OAF 7.x 可用的 v4.0 feature.bin。

官方 3.0 免费包（例如 feature3.0_cn_26.04.10-free.bin）其实是一个 tar.gz，
里面是纯文本 ``feature.cfg`` + ``app_icons/``。OAF 7.x 只认加密的
``feature.bin``（#format v4.0），所以不能直接复制进去，需要转换。

用法::

    python3 tools/convert_v3.py /path/feature3.0_cn_20260410-free.bin
    python3 tools/convert_v3.py /path/feature.cfg -o /tmp/feature.bin

输出默认写到 dist/feature_official_v3_to_v4.bin 和同名 .txt。
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import re
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

from oaf_feature import (  # noqa: E402
    App,
    Class,
    Library,
    decrypt_feature,
    encrypt_feature,
    parse_feature_text,
    validate_library,
)

DEFAULT_CLASSES = {
    "chat": (1, "聊天"),
    "game": (2, "游戏"),
    "video": (3, "视频"),
    "shopping": (4, "购物"),
    "music": (5, "音乐"),
    "employee": (6, "招聘"),
    "job": (6, "招聘"),
    "download": (7, "下载"),
    "website": (8, "常用网站"),
    "learning": (9, "教育"),
    "life": (10, "生活"),
    "tools": (11, "工具"),
    "news": (12, "新闻资讯"),
    "adult": (13, "成人内容"),
    "finance": (14, "金融"),
    "ai": (15, "AI应用"),
    "email": (16, "邮箱"),
}

CLASS_RE = re.compile(r"^#class\s+(\S+)(?:\s+(\d+))?(?:\s+(\S+))?\s*$")
APP_RE = re.compile(r"^(\d+)\s+([^:]+):\[(.*)\]\s*$")


def read_feature_cfg(path: Path) -> str:
    """读取 feature.cfg；支持 tar.gz 包、单独 gzip 文件和纯文本。"""
    data = path.read_bytes()
    if data[:2] == b"\x1f\x8b":
        # 官方包是 tar.gz，里面通常有 feature.cfg
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
                for member in tf.getmembers():
                    if member.isfile() and member.name.rsplit("/", 1)[-1] == "feature.cfg":
                        fh = tf.extractfile(member)
                        if fh:
                            return fh.read().decode("utf-8-sig")
        except tarfile.TarError:
            pass
        # 退化为单个 gzip 文本
        try:
            return gzip.decompress(data).decode("utf-8-sig")
        except OSError as exc:
            raise SystemExit(f"无法解压 {path}: {exc}") from exc
    return data.decode("utf-8-sig")


def glob_to_regex(host: str) -> str:
    """把 v3.0 的 glob（x19.*.netease.com）转成 v4.0 支持的 ^...$ 正则。"""
    out = []
    for ch in host:
        if ch == "*":
            out.append(".*")
        elif ch in r".+?^$()[]{}|\\":
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "^" + "".join(out) + "$"


def convert(text: str) -> tuple[Library, list[str]]:
    warnings: list[str] = []
    classes: dict[int, Class] = {}
    ordered_classes: list[Class] = []
    version = ""

    # 第一遍：分类
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("#version "):
            version = line.split(None, 1)[1].strip().lstrip("v")
            continue
        if not line.startswith("#class "):
            continue
        m = CLASS_RE.match(line)
        if not m:
            warnings.append(f"无法解析分类行：{line!r}")
            continue
        key = m.group(1)
        cid_text = m.group(2)
        name = m.group(3)
        if cid_text:
            cid = int(cid_text)
        elif key in DEFAULT_CLASSES:
            cid = DEFAULT_CLASSES[key][0]
        else:
            warnings.append(f"未知分类且没有 ID：{line!r}")
            continue
        if not name:
            name = DEFAULT_CLASSES.get(key, (cid, f"分类{cid}"))[1]
        if cid in classes:
            continue
        cls = Class(class_id=cid, key=key, name=name)
        classes[cid] = cls
        ordered_classes.append(cls)

    # 第二遍：应用
    apps: dict[int, App] = {}
    duplicated_ids = 0
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = APP_RE.match(line)
        if not m:
            warnings.append(f"第 {lineno} 行不是 v3.0 应用行，已跳过：{line[:80]!r}")
            continue
        appid = int(m.group(1))
        name = m.group(2).strip()
        body = m.group(3)
        cid = appid // 1000
        if cid not in classes:
            warnings.append(f"{name}（{appid}）的分类 {cid} 未定义，已跳过")
            continue
        feats = []
        for chunk in body.split(","):
            chunk = chunk.strip()
            if not chunk:
                continue
            try:
                feats.append(parse_feature_text(chunk))
            except ValueError as exc:
                warnings.append(f"{name} 的特征无法解析（{exc}），已跳过：{chunk[:60]!r}")
        if not feats:
            continue
        if appid in apps:
            duplicated_ids += 1
            existing = apps[appid]
            known = {f.raw for f in existing.features}
            for feat in feats:
                if feat.raw not in known:
                    existing.features.append(feat)
                    known.add(feat.raw)
            continue
        apps[appid] = App(appid=appid, name=name, class_id=cid, features=feats, source=f"line {lineno}")

    # 通配符转 v4.0 正则
    wildcard_count = 0
    for app in apps.values():
        for feat in app.features:
            host = feat.host
            if not host or "*" not in host:
                continue
            if host.startswith("^") and host.endswith("$"):
                continue
            regex = glob_to_regex(host)
            if len(regex) <= 31:
                parts = feat.raw.split(";")
                if len(parts) > 3:
                    parts[3] = regex
                    feat.raw = ";".join(parts)
                    feat.host = regex
                wildcard_count += 1
            else:
                warnings.append(f"{app.name}: 通配符 {host!r} 转正则后超过 31 字节，保留原样（v4.0 可能不生效）")

    # 按分类归组（按 class_id 排序，便于 UI 显示）
    ordered_classes.sort(key=lambda c: c.class_id)
    for cls in ordered_classes:
        cls.apps = sorted(
            (app for app in apps.values() if app.class_id == cls.class_id),
            key=lambda a: a.appid,
        )

    lib = Library(version=version or "official-v3", classes=ordered_classes)
    if duplicated_ids:
        warnings.append(f"合并了 {duplicated_ids} 个重复 appid（官方 v3.0 本身存在重复）")
    if wildcard_count:
        warnings.append(f"转换了 {wildcard_count} 条通配符 host 为 v4.0 正则")
    return lib, warnings


def main() -> int:
    parser = argparse.ArgumentParser(description="官方 OAF v3.0 feature.cfg -> v4.0 feature.bin")
    parser.add_argument("input", type=Path, help="feature3.0_*.bin 或 feature.cfg")
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=ROOT / "dist" / "feature_official_v3_to_v4.bin",
        help="输出 feature.bin 路径",
    )
    parser.add_argument("--text-output", type=Path, help="同时输出明文 .txt（默认与 bin 同名）")
    args = parser.parse_args()

    text = read_feature_cfg(args.input)
    lib, warnings = convert(text)
    errors, vwarnings = validate_library(lib, strict=False)
    all_warnings = warnings + vwarnings
    if errors:
        print(f"❌ 转换结果有 {len(errors)} 个错误：", file=sys.stderr)
        for err in errors:
            print("   -", err, file=sys.stderr)
        return 1

    out_text = lib.to_text(
        extra_comments=[
            "由官方 OAF v3.0 feature.cfg 转换为 v4.0",
            f"来源: {args.input.name}",
            "注意: v3.0 的私有 DPI 载荷特征按原字段保留；通配符 host 已尽量转为 v4.0 正则",
        ]
    )
    data = out_text.encode("utf-8")
    blob = encrypt_feature(data)
    plain, info = decrypt_feature(blob)
    if plain != data:
        raise SystemExit("内部错误：转换结果无法通过解密自检")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(blob)
    text_path = args.text_output or args.output.with_suffix(".txt")
    text_path.write_text(out_text, encoding="utf-8", newline="\n")

    print(
        f"✅ 已转换：{len(lib.classes)} 个分类，{lib.app_count} 个应用，"
        f"{lib.feature_count} 条特征"
    )
    print(f"   bin: {args.output}（{len(blob)} 字节，sha256={hashlib.sha256(blob).hexdigest()}）")
    print(f"   txt: {text_path}")
    print(f"   crc32=0x{info['crc32']:08x} nonce=0x{info['nonce']:016x}")
    if all_warnings:
        print(f"⚠️  {len(all_warnings)} 条提示（前 15 条）：")
        for warning in all_warnings[:15]:
            print("   -", warning)
        if len(all_warnings) > 15:
            print(f"   ... 其余 {len(all_warnings) - 15} 条省略")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
