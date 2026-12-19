"""公开工作流的传输对象生成器。输入文件由调用方按本机签名的安装清单验证。"""
from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import ctypes
import hashlib
import json
import lzma
import os
from pathlib import Path, PurePosixPath
import re
import struct

if __package__:
    from . import distribution as dist
else:
    import distribution as dist


DOMAIN = b"bd2-assistant.transport.v1\n"
MAX_SIZE = 128 << 20
MAX_OBJECTS = 2048
HISTORY_COUNT = 10
KEY_NAME = "transport_public_key.hex"


def public_key():
    directory = Path(__file__).resolve().parent
    if __package__:
        directory = directory.parents[1] / "client/assets"
    key = (directory / KEY_NAME).read_text(encoding="ascii").strip()
    if key != "disabled" and not re.fullmatch(r"4543533120000000[0-9a-f]{128}", key):
        raise dist.ReleaseError("传输公钥格式错误")
    return key


def public_hex(private_key):
    from cryptography.hazmat.primitives.asymmetric import ec

    if not isinstance(private_key, ec.EllipticCurvePrivateKey) or not isinstance(private_key.curve, ec.SECP256R1):
        raise dist.ReleaseError("传输签名必须使用独立的 P-256 密钥")
    point = private_key.public_key().public_numbers()
    return f"4543533120000000{point.x:064x}{point.y:064x}"


def signing_key(secret, installation_key):
    """仅允许读取与模板固定公钥配对的传输私钥。未启用时不生成任何传输对象。"""
    expected = public_key()
    if expected == "disabled" and not secret:
        return None
    if not secret or expected in {"disabled", installation_key}:
        raise dist.ReleaseError("传输签名配置不完整或复用了安装密钥")
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    try:
        key = load_pem_private_key(secret.encode("ascii"), password=None)
    except (TypeError, ValueError):
        raise dist.ReleaseError("传输签名私钥格式错误") from None
    if public_hex(key) != expected:
        raise dist.ReleaseError("传输私钥与部署公钥不一致")
    return key


def digest(data):
    return hashlib.sha256(data).hexdigest()


def manifest_key(installed):
    return f"update/transport/{digest(installed)}.json"


def sign(installed, records, private_key):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    def encode(value):
        return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("ascii")

    payload = encode({"schema_version": 1, "installed_sha256": digest(installed), "objects": records})
    # 同一批次重跑不得因随机签名导致不可变对象发生冲突。
    signature = private_key.sign(DOMAIN + payload, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    r, s = utils.decode_dss_signature(signature)
    signed = encode({"schema_version": 1, "payload_base64": base64.b64encode(payload).decode("ascii"),
                     "signature_hex": f"{r:064x}{s:064x}"})
    if len(signed) > dist.LIMIT:
        raise dist.ReleaseError("传输清单超出上限")
    return signed


class DeltaInput(ctypes.Structure):
    _fields_ = [("data", ctypes.c_char_p), ("size", ctypes.c_size_t), ("editable", ctypes.c_int)]


class DeltaOutput(ctypes.Structure):
    _fields_ = [("data", ctypes.c_void_p), ("size", ctypes.c_size_t)]


def make_delta(old, target):
    """仅生成 RAW PA30，用固定文件时间生成可重复补丁，再用定长输出缓冲区还原验证。"""
    if not 0 < len(old) <= MAX_SIZE or not 0 < len(target) <= MAX_SIZE:
        raise dist.ReleaseError("差分输入大小越界")
    if os.name != "nt":
        raise dist.ReleaseError("MSDelta 需要 Windows 执行节点")
    library = ctypes.WinDLL("msdelta.dll", winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
    flags = ctypes.c_int64
    library.CreateDeltaB.argtypes = [flags, flags, flags, DeltaInput, DeltaInput, DeltaInput, DeltaInput, DeltaInput,
                                      ctypes.POINTER(ctypes.c_uint64), ctypes.c_uint32, ctypes.POINTER(DeltaOutput)]
    library.ApplyDeltaProvidedB.argtypes = [flags, DeltaInput, DeltaInput, ctypes.c_void_p, ctypes.c_size_t]
    library.DeltaFree.argtypes = [ctypes.c_void_p]
    source = DeltaInput(old, len(old), 0)
    result = DeltaOutput()
    timestamp = ctypes.c_uint64(0)
    # 仅在自行检查 128 MiB 边界后放开系统默认的 32 MiB 限制。
    create_flags = 0x20000 if max(len(old), len(target)) > 32 << 20 else 0
    if not library.CreateDeltaB(1, create_flags, 0, source, DeltaInput(target, len(target), 0),
                                DeltaInput(), DeltaInput(), DeltaInput(), ctypes.byref(timestamp), 0, ctypes.byref(result)):
        raise dist.ReleaseError("MSDelta 生成失败")
    try:
        if not result.data or not 4 <= result.size <= 2 * MAX_SIZE:
            raise dist.ReleaseError("MSDelta 输出长度异常")
        patch = ctypes.string_at(result.data, result.size)
    finally:
        library.DeltaFree(result.data)
    restored = ctypes.create_string_buffer(len(target))
    if (not patch.startswith(b"PA30")
            or not library.ApplyDeltaProvidedB(0, source, DeltaInput(patch, len(patch), 0), restored, len(target))
            or digest(restored) != digest(target)):
        raise dist.ReleaseError("MSDelta 补丁还原校验失败")
    return patch


def is_code(name, target):
    if not name.lower().endswith((".exe", ".dll")) or len(target) < 64 or target[:2] != b"MZ":
        return False
    offset = struct.unpack_from("<I", target, 60)[0]
    # 资源 DLL 没有代码段。BCJ 只用于含代码的 x86 / AMD64 PE。
    return (offset + 32 <= len(target) and target[offset:offset + 4] == b"PE\0\0"
            and struct.unpack_from("<H", target, offset + 4)[0] in {0x014C, 0x8664}
            and struct.unpack_from("<I", target, offset + 28)[0] > 0)


def compress(name, target):
    filters = [{"id": lzma.FILTER_X86}] if is_code(name, target) else []
    filters.append({"id": lzma.FILTER_LZMA2, "dict_size": 8 << 20})
    data = lzma.compress(target, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64, filters=filters)
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=16 << 20)
    restored = decoder.decompress(data, max_length=len(target) + 1)
    if not decoder.eof or decoder.unused_data or len(restored) != len(target) or digest(restored) != digest(target):
        raise dist.ReleaseError("LZMA2 压缩对象还原校验失败")
    return data


def eligible(item):
    return (PurePosixPath(item["path"]).name.lower() != "default.ap"
            and 0 < item["size"] <= MAX_SIZE)


def checked_bytes(item, staged):
    path = staged[item["path"]]
    if path.stat().st_size != item["size"]:
        raise dist.ReleaseError("传输基线或目标长度不符")
    data = path.read_bytes()
    if len(data) != item["size"] or digest(data) != item["sha256"]:
        raise dist.ReleaseError("传输基线或目标摘要不符")
    return data


def base_pairs(payload, history):
    """先按安装相对路径、再按唯一文件名匹配改目录的模块。跨路径同摘要由客户端直接复用。"""
    pairs = {}
    versions = set()
    for previous, staged in sorted(history, key=lambda old: dist.version_order(old[0]["version"]), reverse=True):
        version = dist.version_order(previous["version"])
        if version >= dist.version_order(payload["version"]) or version in versions:
            continue
        versions.add(version)
        existing = {item["sha256"] for item in previous["files"]}
        by_path = {item["path"].lower(): item for item in previous["files"] if eligible(item)}
        by_name = {}
        for path, item in by_path.items():
            name = PurePosixPath(path).name
            by_name[name] = item if name not in by_name else None
        for target in payload["files"]:
            if not eligible(target) or target["sha256"] in existing:
                continue
            path = target["path"].lower()
            item = by_path.get(path) or by_name.get(PurePosixPath(path).name)
            if item:
                pairs.setdefault((item["sha256"], target["sha256"]), (item, staged, target))
        if len(versions) == HISTORY_COUNT:
            break
    return pairs


def generate(payload, installed, staged, history, directory, private_key):
    """按目标摘要压缩一次、按新旧摘要对差分一次。只保留比可用整文件更小的补丁。"""
    records, paths = [], {}
    targets = {item["sha256"]: item for item in payload["files"] if eligible(item)}
    smallest = {sha: item["size"] for sha, item in targets.items()}

    def save(kind, target, data, base=None):
        sha = digest(data)
        path = directory / sha
        try:
            with path.open("xb") as output:
                output.write(data)
        except FileExistsError:
            # 并行重复对象仅以摘要去重，上传前另行校验落盘字节。
            pass
        return {"kind": kind, "target_sha256": target["sha256"], "size": len(data), "sha256": sha,
                "base_sha256": base["sha256"] if base else "", "base_size": base["size"] if base else 0}

    def full(item):
        data = compress(item["path"], checked_bytes(item, staged))
        if len(data) < item["size"]:
            return save("xz", item, data)

    def delta(pair):
        old, old_staged, target = pair
        data = make_delta(checked_bytes(old, old_staged), checked_bytes(target, staged))
        if len(data) < smallest[target["sha256"]]:
            return save("msdelta", target, data, old)

    with ThreadPoolExecutor(max_workers=2) as pool:
        for record in pool.map(full, targets.values()):
            if record:
                records.append(record)
                smallest[record["target_sha256"]] = record["size"]
        for record in pool.map(delta, base_pairs(payload, history).values()):
            if record:
                records.append(record)
    # 先保留整文件，再按节省的字节数排序。未列入的文件仍可使用原始对象。
    if len(records) > MAX_OBJECTS:
        records.sort(key=lambda r: (r["kind"] != "xz", r["size"] - smallest[r["target_sha256"]]))
        del records[MAX_OBJECTS:]
    for record in records:
        sha = record["sha256"]
        path = directory / sha
        if sha not in paths:
            if path.stat().st_size != record["size"] or digest(path.read_bytes()) != sha:
                raise dist.ReleaseError("传输对象落盘校验失败")
            paths[sha] = path
    return sign(installed, records, private_key), paths
