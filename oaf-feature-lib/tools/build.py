#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""从 data/*.txt 构建 OAF 特征库。

用法::

    python3 tools/build.py                 # 生成 dist/
    python3 tools/build.py --version 26.12.08
    python3 tools/build.py --strict        # 把警告当错误

数据文件语法（每条应用一行）::

    @class|1|chat|聊天
    # 注释
    1001|QQ|qq.com,qqmail.com,qpic.cn
    1500|Telegram|telegram.org,t.me,telegram.me

appid 必须等于 分类ID*1000 + 序号（1..999）。
"""

from __future__ import annotations

import argparse
import csv
import datetime as _dt
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

from oaf_feature import (  # noqa: E402
    App,
    Class,
    Feature,
    Library,
    MAX_APP_LINE_BYTES,
    MAX_FEATURES_PER_APP,
    MAX_HOST_BYTES,
    decrypt_feature,
    encrypt_feature,
    parse_plaintext,
    validate_library,
)

DATA_DIR = ROOT / "data"
DIST_DIR = ROOT / "dist"

CLASS_RE = re.compile(r"^@class\|(\d+)\|([a-z][a-z0-9_]*)\|([^|]+)$")
APP_RE = re.compile(r"^(\d+)\|([^|]+)\|(.+)$")


def parse_data_file(path: Path) -> list[Class]:
    classes: list[Class] = []
    current: Class | None = None
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("@class|"):
            m = CLASS_RE.match(line)
            if not m:
                raise SystemExit(f"{path.name}:{lineno}: @class 格式错误: {line!r}")
            cid, key, name = int(m.group(1)), m.group(2), m.group(3).strip()
            current = Class(class_id=cid, key=key, name=name)
            classes.append(current)
            continue
        m = APP_RE.match(line)
        if not m:
            raise SystemExit(f"{path.name}:{lineno}: 应用行格式错误: {line!r}")
        if current is None:
            raise SystemExit(f"{path.name}:{lineno}: 应用行出现在 @class 之前")
        appid, name, patterns = int(m.group(1)), m.group(2).strip(), m.group(3)
        if not (1 <= len(patterns.strip()) <= 512):
            raise SystemExit(f"{path.name}:{lineno}: 特征串为空或过长")
        feats = []
        for p in patterns.split(","):
            p = p.strip().lower().rstrip(".")
            if not p:
                continue
            feats.append(Feature(proto="tcp", host=p))
        if not feats:
            raise SystemExit(f"{path.name}:{lineno}: 没有有效域名")
        if len(feats) > MAX_FEATURES_PER_APP:
            raise SystemExit(
                f"{path.name}:{lineno}: {name} 有 {len(feats)} 条规则，超过 {MAX_FEATURES_PER_APP} 条上限"
            )
        current.apps.append(App(appid=appid, name=name, class_id=current.class_id, features=feats, source=path.name))
    return classes


def load_library() -> Library:
    lib = Library()
    files = sorted(DATA_DIR.glob("*.txt"))
    if not files:
        raise SystemExit(f"没有找到数据文件: {DATA_DIR}/*.txt")
    for path in files:
        for cls in parse_data_file(path):
            existing = next((c for c in lib.classes if c.class_id == cls.class_id), None)
            if existing:
                raise SystemExit(f"{path.name}: 分类 {cls.class_id} 已在其他文件中定义")
            lib.classes.append(cls)
    lib.classes.sort(key=lambda c: c.class_id)
    return lib


def default_version() -> str:
    return _dt.datetime.now().strftime("%y.%m.%d")


def write_outputs(lib: Library, version: str, strict: bool) -> int:
    lib.version = version
    errors, warnings = validate_library(lib)
    if warnings:
        print(f"⚠️  {len(warnings)} 条提示：")
        for w in warnings[:30]:
            print("   -", w)
        if len(warnings) > 30:
            print(f"   ... 其余 {len(warnings) - 30} 条省略")
    if errors:
        print(f"❌ {len(errors)} 个错误：", file=sys.stderr)
        for e in errors:
            print("   -", e, file=sys.stderr)
        return 1
    if strict and warnings:
        print("❌ --strict 模式下警告视为错误", file=sys.stderr)
        return 1

    DIST_DIR.mkdir(parents=True, exist_ok=True)
    comments = [
        "OAF 自定义全量特征库（国内外知名网站与 App）",
        "由 oaf-feature-lib 生成；规则按 host 域名子串匹配",
        "仅限个人学习/自用，请遵守当地法律与各平台条款",
    ]
    text = lib.to_text(extra_comments=comments)
    text_bytes = text.encode("utf-8")
    blob = encrypt_feature(text_bytes)

    # 自检：解密后必须与明文完全一致
    decrypted, info = decrypt_feature(blob)
    if decrypted != text_bytes:
        raise SystemExit("内部错误：生成的特征库无法通过解密自检")
    parse_plaintext(decrypted.decode("utf-8"))

    (DIST_DIR / "feature.txt").write_text(text, encoding="utf-8", newline="\n")
    (DIST_DIR / "feature.bin").write_bytes(blob)

    total_features = lib.feature_count
    manifest = {
        "generated_at": _dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "version": version,
        "format": "v4.0",
        "file": "feature.bin",
        "size": len(blob),
        "sha256": hashlib.sha256(blob).hexdigest(),
        "plain_sha256": hashlib.sha256(text_bytes).hexdigest(),
        "plain_size": len(text_bytes),
        "crc32": f"{info['crc32']:08x}",
        "nonce": f"{info['nonce']:016x}",
        "classes": len(lib.classes),
        "apps": lib.app_count,
        "features": total_features,
    }
    (DIST_DIR / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    with (DIST_DIR / "apps.csv").open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["class_id", "class_name", "appid", "app_name", "patterns"])
        for cls in lib.classes:
            for app in cls.apps:
                writer.writerow([cls.class_id, cls.name, app.appid, app.name, " ".join(app.hosts)])

    lines = [
        "# 特征库覆盖统计",
        "",
        f"- 版本：`{version}`",
        f"- 分类：{len(lib.classes)}",
        f"- 应用：{lib.app_count}",
        f"- 域名规则：{total_features}",
        f"- feature.bin：{len(blob)} 字节",
        "",
        "| 分类 | 应用数 | 域名规则数 |",
        "| --- | ---: | ---: |",
    ]
    for cls in lib.classes:
        if not cls.apps:
            continue
        lines.append(f"| {cls.name}（{cls.class_id}） | {len(cls.apps)} | {sum(len(a.features) for a in cls.apps)} |")
    (DIST_DIR / "coverage.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(
        f"✅ 已生成 dist/feature.bin：{len(blob)} 字节，{len(lib.classes)} 个分类，"
        f"{lib.app_count} 个应用，{total_features} 条域名规则"
    )
    print(f"   sha256 = {manifest['sha256']}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="构建 OAF 特征库")
    parser.add_argument("--version", default=default_version(), help="特征库版本号，默认当天 YY.MM.DD")
    parser.add_argument("--strict", action="store_true", help="把冲突提示当作错误")
    args = parser.parse_args()
    lib = load_library()
    return write_outputs(lib, args.version, args.strict)


if __name__ == "__main__":
    raise SystemExit(main())
