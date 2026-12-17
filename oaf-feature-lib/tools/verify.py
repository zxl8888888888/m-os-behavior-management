#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""校验 dist/feature.bin，并运行域名匹配样例。

用法::

    python3 tools/verify.py                 # 完整校验 + 运行 tests/samples.txt
    python3 tools/verify.py --host v.qq.com # 查看某个域名会命中哪个应用
    python3 tools/verify.py --conflicts     # 列出潜在规则抢占
    python3 tools/verify.py --text a.txt    # 校验任意明文特征库
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

from oaf_feature import (  # noqa: E402
    decrypt_feature,
    find_match,
    parse_plaintext,
    validate_library,
)

DEFAULT_BIN = ROOT / "dist" / "feature.bin"
DEFAULT_TEXT = ROOT / "dist" / "feature.txt"
SAMPLES = ROOT / "tests" / "samples.txt"


def load_text(path: Path) -> str:
    if path.suffix == ".bin" or path.name.endswith(".bin"):
        blob = path.read_bytes()
        plain, info = decrypt_feature(blob)
        print(f"🔓 解密成功：明文 {info['plain_len']} 字节，nonce=0x{info['nonce']:016x}，CRC32=0x{info['crc32']:08x}")
        return plain.decode("utf-8")
    return path.read_text(encoding="utf-8")


def run_samples(lib) -> int:
    if not SAMPLES.exists():
        print("（未找到 tests/samples.txt，跳过匹配样例）")
        return 0
    failed = 0
    total = 0
    for raw in SAMPLES.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split("|")]
        if len(parts) != 2:
            print(f"❌ 样例格式错误: {line!r}")
            failed += 1
            continue
        host, expected = parts
        total += 1
        got = find_match(host, lib)
        if expected.isdigit():
            actual = str(got[0].appid) if got else "（无匹配）"
            ok = got is not None and got[0].appid == int(expected)
        else:
            actual = got[0].name if got else "（无匹配）"
            ok = actual == expected
        if not ok:
            failed += 1
            pattern = got[1] if got else "-"
            print(f"❌ {host:<32} 期望 {expected:<12} 实际 {actual:<12} 规则 {pattern}")
    print(f"🧪 匹配样例：{total - failed}/{total} 通过")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="校验 OAF 特征库")
    parser.add_argument("--bin", type=Path, default=DEFAULT_BIN, help="feature.bin 路径")
    parser.add_argument("--text", type=Path, help="直接校验明文特征库")
    parser.add_argument("--host", help="查询域名会命中哪个应用")
    parser.add_argument("--conflicts", action="store_true", help="列出潜在抢占的规则")
    parser.add_argument("--no-samples", action="store_true", help="不运行匹配样例")
    parser.add_argument("--compat", action="store_true", help="兼容模式：允许官方库的载荷/端口特征没有 host，允许重复域名/名称")
    args = parser.parse_args()

    if args.text:
        text = load_text(args.text)
    else:
        if not args.bin.exists():
            print(f"❌ 找不到 {args.bin}，请先运行 tools/build.py", file=sys.stderr)
            return 1
        text = load_text(args.bin)
        if (
            args.bin.resolve() == DEFAULT_BIN.resolve()
            and DEFAULT_TEXT.exists()
            and DEFAULT_TEXT.read_text(encoding="utf-8") != text
        ):
            print("⚠️  dist/feature.txt 与 feature.bin 解密内容不一致（可能只更新了其中一个）")

    try:
        lib = parse_plaintext(text)
    except ValueError as exc:
        print(f"❌ 解析失败：{exc}", file=sys.stderr)
        return 1

    errors, warnings = validate_library(lib, strict=not args.compat)
    print(
        f"📚 解析结果：{len(lib.classes)} 个分类，{lib.app_count} 个应用，{lib.feature_count} 条规则，版本 {lib.version or '?'}"
    )
    if errors:
        print(f"❌ {len(errors)} 个错误：", file=sys.stderr)
        for e in errors:
            print("   -", e, file=sys.stderr)
        return 1
    print("✅ 结构校验通过")
    if warnings:
        print(f"⚠️  {len(warnings)} 条提示（前 20 条）：")
        for w in warnings[:20]:
            print("   -", w)

    if args.conflicts:
        print("\n潜在抢占明细：")
        for w in warnings:
            if "潜在抢占" in w:
                print("   -", w)

    if args.host:
        got = find_match(args.host, lib)
        if got:
            app, pattern = got
            print(f"🔎 {args.host} -> {app.name}（appid={app.appid}，命中规则 {pattern!r}）")
        else:
            print(f"🔎 {args.host} -> 无匹配")

    if not args.no_samples:
        return run_samples(lib)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
