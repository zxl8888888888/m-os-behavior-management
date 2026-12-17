#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OAF (OpenAppFilter) 特征库格式工具。

实现 feature.bin v4.0 的加解密、文本解析、校验与匹配模拟。

feature.bin 结构（小端）::

    offset  size  field
    0       4     magic "FWXB"
    4       1     format version = 1
    5       1     algorithm      = 1 (XTEA-CTR)
    6       2     header size    = 24
    8       4     plaintext length
    12      4     plaintext CRC32
    16      8     nonce (XTEA-CTR initial counter)
    24      N     ciphertext

明文为 UTF-8 文本，行格式::

    #version 26.12.08
    #format v4.0
    #class chat 1 聊天
    1001~QQ:[tcp;;;qq.com;;,tcp;;;qqmail.com;;]

特征字段（7+1 个，分号分隔）::

    proto;sport;dport;host;request;dict;search;ignore

本工具只生成 host 域名匹配规则，即 ``tcp;;;<host>;;``。
"""

from __future__ import annotations

import binascii
import math
import os
import re
import struct
from dataclasses import dataclass, field
from typing import Iterable, Optional

MAGIC = b"FWXB"
FORMAT_VERSION = 1
ALGO_XTEA_CTR = 1
HEADER_SIZE = 24
HEADER = struct.Struct("<4sBBHIIQ")

# 与 open-app-filter/src/fwx_feature.c 完全一致的 128-bit 密钥
XTEA_KEY = (0x8F4C29A1, 0x73B6D502, 0xC14E87F3, 0x2AD95B60)
DELTA = 0x9E3779B9
MASK32 = 0xFFFFFFFF

FEATURE_FORMAT = "v4.0"
MAX_FEATURE_BIN = 20 * 1024 * 1024

# 内核/用户态限制（见 oaf/src/fwx.h、fwx_common.c）
MAX_APP_NAME_BYTES = 63          # MAX_APP_NAME_LEN 64，留 1 字节
MAX_CLASS_NAME_BYTES = 31        # sscanf %31s
MAX_APP_LINE_BYTES = 799         # MAX_FEATURE_LINE_LEN 800
MAX_FEATURE_BYTES = 127          # MAX_FEATURE_STR_LEN 128
MAX_FEATURES_PER_APP = 16        # MAX_FEATURE_NUM_PER_APP
MAX_HOST_BYTES = 31              # add_app_feature() 中 char host_url[32]
MAX_APPS = 1024                  # MAX_SUPPORT_APP_NUM
MAX_CLASSES = 16                 # MAX_APP_TYPE

APP_NAME_FORBIDDEN = set(":~[];,")
HOST_RE = re.compile(r"^[a-z0-9][a-z0-9.-]*\.[a-z0-9-]+$")

# ---------------------------------------------------------------------------
# XTEA-CTR
# ---------------------------------------------------------------------------


def _xtea_encrypt_block(v0: int, v1: int) -> tuple[int, int]:
    total = 0
    for _ in range(32):
        v0 = (v0 + ((((v1 << 4) & MASK32) ^ (v1 >> 5)) + v1 ^ (total + XTEA_KEY[total & 3]))) & MASK32
        total = (total + DELTA) & MASK32
        v1 = (v1 + ((((v0 << 4) & MASK32) ^ (v0 >> 5)) + v0 ^ (total + XTEA_KEY[(total >> 11) & 3]))) & MASK32
    return v0, v1


def xtea_ctr_crypt(data: bytes, nonce: int) -> bytes:
    """XTEA-CTR：counter 为 64 位，低 32 位在前；与 C 实现逐字节一致。"""
    out = bytearray(data)
    counter = nonce
    for offset in range(0, len(out), 8):
        v0, v1 = _xtea_encrypt_block(counter & MASK32, (counter >> 32) & MASK32)
        stream = struct.pack("<II", v0, v1)
        for i in range(min(8, len(out) - offset)):
            out[offset + i] ^= stream[i]
        counter = (counter + 1) & 0xFFFFFFFFFFFFFFFF
    return bytes(out)


def crc32(data: bytes) -> int:
    return binascii.crc32(data) & 0xFFFFFFFF


def encrypt_feature(plaintext: bytes, nonce: Optional[int] = None) -> bytes:
    if nonce is None:
        nonce = int.from_bytes(os.urandom(8), "little")
    if not (0 <= nonce < (1 << 64)):
        raise ValueError("nonce out of range")
    cipher = xtea_ctr_crypt(plaintext, nonce)
    header = HEADER.pack(
        MAGIC,
        FORMAT_VERSION,
        ALGO_XTEA_CTR,
        HEADER_SIZE,
        len(plaintext),
        crc32(plaintext),
        nonce,
    )
    return header + cipher


def decrypt_feature(blob: bytes) -> tuple[bytes, dict]:
    if len(blob) < HEADER_SIZE or len(blob) > HEADER_SIZE + MAX_FEATURE_BIN:
        raise ValueError("文件长度非法")
    magic, version, algo, header_size, plain_len, expected_crc, nonce = HEADER.unpack(
        blob[:HEADER_SIZE]
    )
    if magic != MAGIC:
        raise ValueError("不是 OAF feature.bin（magic 不匹配）")
    if version != FORMAT_VERSION or algo != ALGO_XTEA_CTR or header_size != HEADER_SIZE:
        raise ValueError(f"不支持的格式 version={version} algo={algo} header={header_size}")
    if plain_len == 0 or plain_len > MAX_FEATURE_BIN:
        raise ValueError("明文长度非法")
    if len(blob) != HEADER_SIZE + plain_len:
        raise ValueError("文件长度与头部声明不一致")
    plain = xtea_ctr_crypt(blob[HEADER_SIZE:], nonce)
    if crc32(plain) != expected_crc:
        raise ValueError("CRC32 校验失败（文件损坏或密钥不匹配）")
    return plain, {
        "version": version,
        "algorithm": algo,
        "plain_len": plain_len,
        "crc32": expected_crc,
        "nonce": nonce,
    }


# ---------------------------------------------------------------------------
# 数据模型
# ---------------------------------------------------------------------------


@dataclass
class Feature:
    proto: str = "tcp"
    sport: str = ""
    dport: str = ""
    host: str = ""
    request: str = ""
    dict_: str = ""
    search: str = ""
    ignore: str = ""
    raw: str = ""

    @property
    def text(self) -> str:
        # 解析官方 v3.0/v4.0 时保留原始特征串，避免丢失 dport/dict/request 等字段
        if self.raw:
            return self.raw
        return f"{self.proto};;;{self.host};;"

    def fields(self) -> list[str]:
        return [self.proto, self.sport, self.dport, self.host, self.request, self.dict_]


@dataclass
class App:
    appid: int
    name: str
    class_id: int
    features: list[Feature] = field(default_factory=list)
    source: str = ""

    @property
    def hosts(self) -> list[str]:
        return [f.host for f in self.features]

    @property
    def line(self) -> str:
        body = ",".join(f.text for f in self.features)
        return f"{self.appid}~{self.name}:[{body}]"


@dataclass
class Class:
    class_id: int
    key: str
    name: str
    apps: list[App] = field(default_factory=list)


@dataclass
class Library:
    version: str = ""
    classes: list[Class] = field(default_factory=list)

    @property
    def apps(self) -> list[App]:
        result: list[App] = []
        for cls in self.classes:
            result.extend(cls.apps)
        return result

    @property
    def app_count(self) -> int:
        return len(self.apps)

    @property
    def feature_count(self) -> int:
        return sum(len(app.features) for cls in self.classes for app in cls.apps)

    def to_text(self, extra_comments: Optional[list[str]] = None) -> str:
        lines = [f"#version {self.version}", f"#format {FEATURE_FORMAT}", "#type 0", "#free 1"]
        for comment in extra_comments or []:
            lines.append(f"# {comment}" if not comment.startswith("#") else comment)
        lines.append("#id name:[proto;sport;dport;host url;request;dict;search str;]")
        for cls in self.classes:
            if not cls.apps:
                continue
            lines.append("")
            lines.append(f"#class {cls.key} {cls.class_id} {cls.name}")
            for app in cls.apps:
                lines.append(app.line)
        return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# 解析
# ---------------------------------------------------------------------------


def parse_feature_text(text: str) -> Feature:
    """解析单条特征；官方库可能含 6/8 个字段，统一补齐。"""
    raw = text.strip()
    if not raw:
        raise ValueError("空特征")
    parts = raw.split(";")
    # 末尾分号会产生最后一个空字段，去掉
    if parts and parts[-1] == "":
        parts = parts[:-1]
    if len(parts) < 4:
        raise ValueError(f"特征字段不足: {raw!r}")
    if len(parts) < 6:
        parts += [""] * (6 - len(parts))
    f = Feature(
        proto=parts[0].strip(),
        sport=parts[1].strip(),
        dport=parts[2].strip(),
        host=parts[3].strip(),
        request=parts[4].strip(),
        dict_=parts[5].strip(),
        search=parts[6].strip() if len(parts) > 6 else "",
        ignore=parts[7].strip() if len(parts) > 7 else "",
        raw=raw,
    )
    return f


APP_LINE_RE = re.compile(r"^(\d+)~([^:~\[\];,]+):\[(.*)\]\s*$")
CLASS_LINE_RE = re.compile(r"^#class\s+(\S+)\s+(\d+)\s+(\S+)\s*$")


def parse_plaintext(text: str) -> Library:
    lib = Library()
    current: Optional[Class] = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#version "):
            lib.version = line.split(None, 1)[1].strip()
            continue
        if line.startswith("#class "):
            m = CLASS_LINE_RE.match(line)
            if not m:
                raise ValueError(f"第 {lineno} 行 #class 格式错误: {line!r}")
            key, cid, name = m.group(1), int(m.group(2)), m.group(3)
            current = Class(class_id=cid, key=key, name=name)
            lib.classes.append(current)
            continue
        if line.startswith("#"):
            continue
        m = APP_LINE_RE.match(line)
        if not m:
            raise ValueError(f"第 {lineno} 行应用行格式错误: {line[:80]!r}")
        if current is None:
            raise ValueError(f"第 {lineno} 行应用行出现在 #class 之前")
        appid, name, body = int(m.group(1)), m.group(2).strip(), m.group(3)
        if not body:
            raise ValueError(f"第 {lineno} 行应用没有特征")
        feats = []
        for chunk in body.split(","):
            chunk = chunk.strip()
            if not chunk:
                continue
            feats.append(parse_feature_text(chunk))
        current.apps.append(
            App(appid=appid, name=name, class_id=current.class_id, features=feats, source=f"line {lineno}")
        )
    return lib


# ---------------------------------------------------------------------------
# 校验
# ---------------------------------------------------------------------------


def _byte_len(s: str) -> int:
    return len(s.encode("utf-8"))


def validate_library(lib: Library, strict: bool = True) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []

    if not lib.version:
        errors.append("缺少 #version")
    if len(lib.classes) > MAX_CLASSES:
        errors.append(f"分类数 {len(lib.classes)} 超过上限 {MAX_CLASSES}")

    seen_ids: dict[int, str] = {}
    seen_names: dict[str, int] = {}
    seen_hosts: dict[str, str] = {}
    class_ids: set[int] = set()

    for cls in lib.classes:
        if not (1 <= cls.class_id <= MAX_CLASSES):
            errors.append(f"分类 ID 非法: {cls.class_id}")
        if cls.class_id in class_ids:
            errors.append(f"分类 ID 重复: {cls.class_id}")
        class_ids.add(cls.class_id)
        if not re.fullmatch(r"[a-z][a-z0-9_]*", cls.key):
            errors.append(f"分类 key 非法: {cls.key!r}")
        if not cls.name or _byte_len(cls.name) > MAX_CLASS_NAME_BYTES or any(c.isspace() for c in cls.name):
            errors.append(f"分类名非法（不能含空格，≤{MAX_CLASS_NAME_BYTES} 字节）: {cls.name!r}")
        if not cls.apps:
            warnings.append(f"分类 {cls.class_id} {cls.name} 没有应用")

        for app in cls.apps:
            if app.class_id != cls.class_id:
                errors.append(f"应用 {app.name} 的 class_id 与所在分类不一致")
            if app.appid <= 0 or app.appid // 1000 != cls.class_id:
                errors.append(f"应用 {app.name} 的 appid={app.appid} 与分类 {cls.class_id} 不匹配")
            if app.appid % 1000 == 0:
                errors.append(f"应用 {app.name} 的 appid 非法: {app.appid}")
            if app.appid in seen_ids:
                errors.append(f"appid 重复: {app.appid} ({seen_ids[app.appid]} / {app.name})")
            seen_ids[app.appid] = app.name
            if not app.name or _byte_len(app.name) > MAX_APP_NAME_BYTES:
                errors.append(f"应用名非法或过长: {app.name!r}")
            if any(ch in APP_NAME_FORBIDDEN or ch == "#" for ch in app.name):
                errors.append(f"应用名含非法字符 {sorted(APP_NAME_FORBIDDEN)}/#: {app.name!r}")
            if app.name in seen_names:
                message = f"应用名重复: {app.name}（appid {seen_names[app.name]} / {app.appid}）"
                (errors if strict else warnings).append(message)
            seen_names[app.name] = app.appid

            if not (1 <= len(app.features) <= MAX_FEATURES_PER_APP):
                errors.append(f"{app.name}: 特征数 {len(app.features)} 不在 1..{MAX_FEATURES_PER_APP}")
            if _byte_len(app.line) > MAX_APP_LINE_BYTES:
                errors.append(f"{app.name}: 应用行 {_byte_len(app.line)} 字节，超过 {MAX_APP_LINE_BYTES}")

            for feat in app.features:
                if feat.proto not in ("tcp", "udp"):
                    errors.append(f"{app.name}: proto 必须是 tcp/udp: {feat.proto!r}")
                if not feat.host:
                    has_other_match = bool(
                        feat.sport or feat.dport or feat.request or feat.dict_ or feat.search
                    )
                    if not has_other_match:
                        errors.append(f"{app.name}: 特征既没有 host，也没有端口/载荷条件")
                    elif strict:
                        errors.append(f"{app.name}: 空 host（严格模式）")
                    else:
                        warnings.append(f"{app.name}: 载荷/端口特征没有 host")
                    if _byte_len(feat.text) > MAX_FEATURE_BYTES:
                        errors.append(f"{app.name}: 单条特征超过 {MAX_FEATURE_BYTES} 字节")
                    continue
                is_regex = feat.host.startswith("^") and "*" in feat.host and feat.host.endswith("$")
                if len(feat.host) > MAX_HOST_BYTES:
                    errors.append(f"{app.name}: host {feat.host!r} 超过 {MAX_HOST_BYTES} 字节")
                if not is_regex:
                    if strict:
                        if not HOST_RE.match(feat.host):
                            errors.append(f"{app.name}: host 含非法字符或格式: {feat.host!r}")
                    elif not re.fullmatch(r"[a-z0-9.*_-]+", feat.host):
                        errors.append(f"{app.name}: host 含非法字符或格式: {feat.host!r}")
                if "#" in feat.host or any(c.isspace() for c in feat.host):
                    errors.append(f"{app.name}: host 不能包含 #/空格: {feat.host!r}")
                if _byte_len(feat.text) > MAX_FEATURE_BYTES:
                    errors.append(f"{app.name}: 单条特征超过 {MAX_FEATURE_BYTES} 字节")
                if feat.host in seen_hosts and seen_hosts[feat.host] != app.name:
                    message = (
                        f"host 规则被多个应用占用: {feat.host!r} -> "
                        f"{seen_hosts[feat.host]} / {app.name}"
                    )
                    (errors if strict else warnings).append(message)
                seen_hosts.setdefault(feat.host, app.name)

    if lib.app_count > MAX_APPS:
        errors.append(f"应用总数 {lib.app_count} 超过 {MAX_APPS}")

    # 子串前缀抢占检查
    patterns = [
        (h, a.name)
        for a in lib.apps
        for h in a.hosts
        if h and not (h.startswith("^") and "*" in h and h.endswith("$"))
    ]
    patterns.sort(key=lambda x: (len(x[0]), x[0]))
    for short, short_app in patterns:
        for long, long_app in patterns:
            if short_app == long_app or len(short) >= len(long):
                continue
            idx = long.find(short)
            if idx >= 0 and idx + len(short) < len(long):
                warnings.append(
                    f"潜在抢占: {short_app} 的 {short!r} 会在 {long_app} 的 {long!r} 之前命中"
                )
    return errors, warnings


# ---------------------------------------------------------------------------
# 匹配模拟（与内核 Aho-Corasick 行为一致）
# ---------------------------------------------------------------------------


def find_match(host: str, lib: Library) -> Optional[tuple[App, str]]:
    """返回最早结束的规则；同一结束位置取更长（更深节点）的规则。"""
    host = host.lower().strip().rstrip(".")
    candidates: list[tuple[int, int, App, str]] = []
    for app in lib.apps:
        for pattern in app.hosts:
            if not pattern:
                continue
            if pattern.startswith("^") and "*" in pattern and pattern.endswith("$"):
                continue
            start = 0
            while True:
                idx = host.find(pattern, start)
                if idx < 0:
                    break
                candidates.append((idx + len(pattern), len(pattern), app, pattern))
                start = idx + 1
    if not candidates:
        return None
    candidates.sort(key=lambda c: (c[0], -c[1]))
    _, _, app, pattern = candidates[0]
    return app, pattern


def collect_conflicts(lib: Library) -> list[str]:
    """更详细的冲突列表（verify 用）。"""
    _, warnings = validate_library(lib)
    return warnings


__all__ = [
    "App",
    "Class",
    "Feature",
    "Library",
    "collect_conflicts",
    "crc32",
    "decrypt_feature",
    "encrypt_feature",
    "find_match",
    "parse_feature_text",
    "parse_plaintext",
    "validate_library",
    "xtea_ctr_crypt",
]
