"""发行仓库专用入口。只处理固定仓库的已签候选，不检出产品源码或运行包内程序。"""
from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import hashlib
from http.client import HTTPException
import io
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
from urllib.error import HTTPError
from urllib.request import Request, build_opener
import zipfile
import zlib

if __package__:
    from . import cloud_transport as transport, distribution as dist
else:
    import cloud_transport as transport
    import distribution as dist

# 来自正式客户端的 BCRYPT_ECCPUBLIC_BLOB。禁止从事件、附件或候选加载信任根。
PUBLIC_KEY = "4543533120000000013636ad6ad342b34f71148edd9c6a5af40d8698199e6484a5614f480e789333f971d29b731a2a679e6f9590fc55570ece0efcf74943804026bf51c6c54c4fc3"
EVENT = "bd2a-publish-v2"
OWNER = "cunhan1009"


def require(condition, message):
    if not condition:
        raise dist.ReleaseError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def positive(value):
    return type(value) is int and value > 0


def sha(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "JSON 存在重复字段")
    return result


def parse(data):
    require(0 < len(data) <= dist.LIMIT, "清单长度越界")
    value = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)
    require(type(value) is dict and type(value.get("schema_version")) is int, "清单类型错误")
    return value


def verified_payload(signed, *, transfer=False):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    envelope = parse(signed)
    require(len(envelope) == 3 and envelope["schema_version"] == 1
            and re.fullmatch("[0-9a-f]{128}", envelope["signature_hex"]), "签名封装错误")
    payload = base64.b64decode(envelope["payload_base64"], validate=True)
    trusted = transport.public_key() if transfer else PUBLIC_KEY
    if transfer:
        require(trusted not in ("disabled", PUBLIC_KEY), "需要独立传输公钥")
    blob = bytes.fromhex(trusted)
    require(len(blob) == 72 and blob[:8] == b"ECS1\x20\x00\x00\x00", "更新公钥格式错误")
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + blob[8:])
    raw = bytes.fromhex(envelope["signature_hex"])
    signature = utils.encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    try:
        domain = transport.DOMAIN if transfer else b"bd2-assistant.update.v1\n"
        key.verify(signature, domain + payload, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise dist.ReleaseError("更新签名无效") from None
    return parse(payload)


def validate_files(files):
    require(type(files) is list and 0 < len(files) <= 2048, "文件数量异常")
    names = set()
    total = 0
    for item in files:
        name = item["path"].lower()
        parts = name.split("/")
        require(re.fullmatch(r"[a-z0-9._ /-]{1,220}", name) and item["path"].isascii()
                and all(p and p.strip(" .") == p and not re.fullmatch(
                    r"con|prn|aux|nul|com[0-9]|lpt[0-9]", p.split(".")[0].rstrip()) for p in parts)
                and parts[0] not in {dist.INSTALLED, ".bd2-update", "probe"}
                and not name.endswith((".pdb", ".dpapi", ".env", ".cpp", ".h", ".obj", ".lib", ".ttf", ".ttc", ".otf"))
                and name not in names, "不允许的文件路径或大小写重名")
        names.add(name)
        require(len(item) == 4 and type(item["size"]) is int and 0 <= item["size"] <= 5 << 30
                and sha(item["sha256"]) and item["url"] == f'{dist.R2}/files/{item["sha256"]}.bin',
                "文件大小、摘要或下载地址无效")
        total += item["size"]
    require(total <= 20 << 30, "安装包解压总量过大")
    dist.channel_key(files)
    for name in names:
        require(all(name[:i] not in names for i, c in enumerate(name) if c == "/"), "安装路径存在文件和目录冲突")


def verify_channel(signed):
    channel = verified_payload(signed)
    require(len(channel) == 6 and channel["schema_version"] == 2 and channel["kind"] == "bd2-assistant-stable"
            and positive(channel["package_size"]) and channel["package_size"] < 2 << 30
            and sha(channel["package_sha256"]), "签名通道格式错误")
    installed = channel["installed_manifest"].encode("utf-8")
    payload = verified_payload(installed)
    version = channel["version"]
    dist.version_order(version)
    name = f"BD2-Assistant-{version}-win-x64.zip"
    require(len(payload) == 8 and payload["schema_version"] == 2 and payload["product"] == "bd2-assistant"
            and payload["platform"] == "windows-x64" and payload["version"] == version
            and re.fullmatch("[0-9a-f]{40}", payload["build_identity"])
            and len(payload["notes"].encode("utf-8")) <= 65536
            and payload["package_url"] == f"{dist.R2}/releases/v{version}/{name}", "非正式构建或安装身份错误")
    validate_files(payload["files"])
    assets = {name: {"size": channel["package_size"], "sha256": channel["package_sha256"]},
              "stable.json": {"size": len(signed), "sha256": digest(signed)}}
    return payload, installed, assets


def public(url, **options):
    return dist.retry_read(lambda: dist.fetch_public(url, **options))


def check_bridge(target_version, *, latest=None, download=public, r2_only=False):
    signed = download(dist.STABLE)
    require(digest(signed) == dist.BRIDGE_SHA256, "R2 过渡版稳定入口已变化")
    payload, _, _ = verify_channel(signed)
    require(dist.channel_key(payload["files"]) == dist.STABLE_KEY
            and dist.version_order(payload["version"]) < dist.version_order(target_version), "过渡版布局或版本无效")
    if not r2_only:
        require(latest and latest.get("tag_name") == "v" + payload["version"] and latest.get("draft") is False
                and latest.get("prerelease") is False and download(dist.BACKUP_STABLE) == signed,
                "GitHub Latest 未保留过渡版")


def verify_transport(signed, payload, installed):
    manifest = verified_payload(signed, transfer=True)
    records = manifest["objects"]
    require(len(manifest) == 3 and manifest["schema_version"] == 1
            and manifest["installed_sha256"] == digest(installed)
            and type(records) is list and len(records) <= transport.MAX_OBJECTS, "传输清单未绑定候选安装身份")
    targets = {item["sha256"]: item["size"] for item in payload["files"] if transport.eligible(item)}
    resources = {item["sha256"] for item in payload["files"] if item["path"].rsplit("/", 1)[-1].lower() == "default.ap"}
    pairs = set()
    for item in records:
        target, base = item["target_sha256"], item["base_sha256"]
        require(len(item) == 6 and target in targets and target not in resources and sha(item["sha256"])
                and positive(item["size"]) and item["size"] < targets[target] and (target, base) not in pairs,
                "传输对象目标、大小或摘要错误")
        pairs.add((target, base))
        if item["kind"] == "xz":
            require(base == "" and type(item["base_size"]) is int and item["base_size"] == 0, "压缩对象基线无效")
        else:
            require(item["kind"] == "msdelta" and sha(base) and base != target and base not in resources
                    and positive(item["base_size"]) and item["base_size"] <= transport.MAX_SIZE, "差分对象基线无效")
    return records


def transport_proof(signed, records):
    return {"sha256": digest(signed), "objects_verified": len(records),
            "patches_verified": sum(i["kind"] == "msdelta" for i in records)}


class GitHub:
    def __init__(self, token):
        self.token = token

    def request(self, path, fields=None, missing=False):
        def send():
            headers = {"User-Agent": dist.AGENT, "Accept": "application/vnd.github+json"}
            if self.token:
                headers["Authorization"] = "Bearer " + self.token
            if fields:
                headers["Content-Type"] = "application/json"
            url = dist.API + "/releases" + ("" if path.startswith("?") else "/") + path
            req = Request(url, headers=headers, method="PATCH" if fields else "GET",
                          data=json.dumps(fields).encode() if fields else None)
            try:
                with build_opener(dist.NoRedirect()).open(req, timeout=45) as response:
                    require(response.status == 200, "GitHub 发行接口响应异常")
                    return json.load(response)
            except HTTPError as exc:
                if missing and exc.code == 404:
                    return None
                if exc.code in (403, 429):
                    operation = "更新发行信息" if fields else "读取发行信息"
                    if path == "latest":
                        operation = "查询 Latest"
                    raise dist.github_api_error(exc, operation) from None
                if exc.code in (408, 500, 502, 503, 504):
                    raise dist.TransientError("GitHub 发行接口暂时不可用") from None
                raise dist.ReleaseError(f"GitHub 发行接口失败（HTTP {exc.code}）") from None
            except (OSError, HTTPException):
                raise dist.TransientError("GitHub 发行接口连接中断") from None

        # PATCH 结果不明时交由同候选重跑，不能对已变化的 Latest 盲目重放。
        return send() if fields else dist.retry_read(send)

    def download(self, asset, output):
        dist.github_binary(self.token, f'/releases/assets/{asset["id"]}', output, asset["size"], asset["digest"][7:])


def history_candidates(github, target_version):
    """按数值版本倒序检查全部发行记录，不依赖 API 返回顺序、Latest 或最新一页。"""
    target = dist.version_order(target_version)
    candidates = {}
    page = 1
    while True:
        releases = github.request(f"?per_page=100&page={page}")
        require(isinstance(releases, list) and len(releases) <= 100, "GitHub 历史发行列表无效")
        for remote in releases:
            tag = remote.get("tag_name", "")
            if remote.get("draft") is not False or remote.get("prerelease") is not False or not tag.startswith("v"):
                continue
            try:
                version = dist.version_order(tag[1:])
            except dist.ReleaseError:
                continue
            if version < target:
                candidates[version] = remote
        if len(releases) < 100:
            break
        page += 1
    return [candidates[key] for key in sorted(candidates, reverse=True)]


def read_history_release(github, remote, directory):
    assets = {item["name"]: item for item in remote["assets"]}
    manifest = assets["stable.json"]
    require(positive(manifest["id"]) and positive(manifest["size"]) and manifest["size"] <= dist.LIMIT
            and re.fullmatch("sha256:[0-9a-f]{64}", manifest["digest"]), "历史清单元数据无效")
    output = io.BytesIO()
    github.download(manifest, output)
    payload, installed, expected = verify_channel(output.getvalue())
    dist.release_metadata(remote, "v" + payload["version"], payload["notes"], expected, complete=True)
    name = next(iter(expected))
    require(positive(assets[name]["id"]), "历史整包身份无效")
    size = sum(item["size"] for item in payload["files"]) + expected[name]["size"]
    require(size + (1 << 30) <= shutil.disk_usage(directory).free, "历史整包超过可用空间")
    # 使用本地序号，历史版本标签、文件路径、下载 URL 均不参与临时路径构造。
    archive = directory / "source.zip"
    with archive.open("x+b") as file:
        github.download(assets[name], file)
        file.seek(0)
        require(archive.stat().st_size == expected[name]["size"]
                and hashlib.file_digest(file, "sha256").hexdigest() == expected[name]["sha256"], "历史整包摘要错误")
    return payload, dist.verify_archive(archive, payload, installed, staging=directory)


def history(github, version, directory):
    result = []
    for index, remote in enumerate(history_candidates(github, version)):
        staging = directory / f"previous-{index}"
        staging.mkdir()
        try:
            previous, paths = read_history_release(github, remote, staging)
        except (dist.ReleaseError, KeyError, ValueError, TypeError, zipfile.BadZipFile, zlib.error):
            print(f'{remote["tag_name"]} 不是可用的已签基线，继续检查更早版本', file=sys.stderr)
            continue
        result.append((previous, paths))
        if len(result) == transport.HISTORY_COUNT:
            break
    print("已核验直达差分基线 " + ", ".join(p["version"] for p, _ in result), file=sys.stderr, flush=True)
    return result


def publish_transport(github, store, directory, payload, installed, staged, signer):
    key = transport.manifest_key(installed)
    signed, _ = store.current(key)
    if signed is None:
        sources = history(github, payload["version"], directory)
        output = directory / "transport"
        output.mkdir()
        signed, paths = transport.generate(payload, installed, staged, sources, output, signer)
        records = verify_transport(signed, payload, installed)
        by_hash = {item["sha256"]: item for item in records}

        def upload(sha):
            store.put_file(f"transport/{sha}.bin", paths[sha], by_hash[sha])

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(upload, by_hash))
        manifest = output / "manifest.json"
        manifest.write_bytes(signed)
        store.put_file(key, manifest, {"size": len(signed), "sha256": digest(signed)})
    # 同候选续传时复用已签名的不可变清单，不受历史可用性或系统压缩器变化影响。
    require(public(f"{dist.R2}/{key}") == signed, "传输清单公开回读失败")
    records = verify_transport(signed, payload, installed)

    def check(item):
        public(f'{dist.R2}/transport/{item["sha256"]}.bin', expected=item)

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(check, records))
    return transport_proof(signed, records)


def check_request(data):
    require(set(data) == {"operation", "tag", "release_id", "stable_sha256", "previous_sha256",
                          "source_commit", "latest_id", "latest_tag"}
            and data["operation"] in {"publish", "sync"} and positive(data["release_id"])
            and data["tag"].startswith("v") and sha(data["stable_sha256"])
            and (data["previous_sha256"] is None or sha(data["previous_sha256"]))
            and re.fullmatch("[0-9a-f]{40}", data["source_commit"]), "发布请求身份错误")
    dist.version_order(data["tag"][1:])
    if data["latest_id"] is not None or data["latest_tag"] is not None:
        require(positive(data["latest_id"]) and data["latest_tag"].startswith("v"), "Latest 基线格式错误")
        dist.version_order(data["latest_tag"][1:])


def check_latest(github, data, *, final=False, modular=False):
    latest = github.request("latest", missing=True)
    if modular:
        check_bridge(data["tag"][1:], latest=latest)
        require((latest["id"], latest["tag_name"]) == (data["latest_id"], data["latest_tag"]),
                "GitHub Latest 基线已变化")
        return False
    if latest is not None:
        require(latest["draft"] is False and latest["prerelease"] is False, "Latest 状态不合法")
        if (latest["id"], latest["tag_name"]) == (data["release_id"], data["tag"]):
            return True
        require(latest["tag_name"].startswith("v") and latest["id"] != data["release_id"]
                and dist.version_order(latest["tag_name"][1:]) < dist.version_order(data["tag"][1:]),
                "GitHub 已有更高版本或同版本冲突")
    require(not final and ((latest or {}).get("id"), (latest or {}).get("tag_name"))
            == (data["latest_id"], data["latest_tag"]), "GitHub Latest 基线已变化")
    return False


def check_release(remote, data, payload, assets, *, complete, allow_pending=False):
    require(remote["id"] == data["release_id"] and remote["name"] == "BD2A " + data["tag"]
            and remote["target_commitish"] == "main", "发行版 ID、标题或目标不一致")
    seen = dist.release_metadata(remote, data["tag"], payload["notes"], assets, complete=complete,
                                 allow_pending=allow_pending)
    require(seen == set(assets), "草稿附件不完整")
    if complete:
        require(datetime.fromisoformat(remote["published_at"].replace("Z", "+00:00")).utcoffset() is not None,
                "发行版发布时间无效")


def check_primary(store, data, signed, key):
    if store is None:
        require(public(f"{dist.R2}/{key}") == signed, "补同步只允许 R2 当前签名版本")
        return signed, None
    current, etag = store.current(key)
    if current != signed:
        require((digest(current) if current is not None else None) == data["previous_sha256"], "R2 基线已变化")
        if current is not None:
            old, _, _ = verify_channel(current)
            require(etag and dist.channel_key(old["files"]) == key
                    and dist.version_order(old["version"]) < dist.version_order(data["tag"][1:]),
                    "R2 禁止同版本替换或降级")
    return current, etag


def publish(data, github, store, directory, *, transport_secret=""):
    check_request(data)
    require((store is None) == (data["operation"] == "sync"), "发布模式与存储权限不匹配")
    release_id = str(data["release_id"])
    tag = data["tag"]
    remote = github.request(release_id)
    require(remote["id"] == data["release_id"] and remote["tag_name"] == tag
            and len(remote["assets"]) == 2 and all(positive(a["id"]) for a in remote["assets"]),
            "发行版身份或附件数量异常")
    assets_by_name = {a["name"]: a for a in remote["assets"]}
    manifest = assets_by_name.get("stable.json")
    require(manifest and manifest["state"] == "uploaded" and positive(manifest["size"])
            and manifest["size"] <= dist.LIMIT and manifest["digest"] == "sha256:" + data["stable_sha256"],
            "清单附件与派发请求不符")
    output = io.BytesIO()
    github.download(manifest, output)
    signed = output.getvalue()
    require(digest(signed) == data["stable_sha256"], "清单摘要错误")
    payload, installed, assets = verify_channel(signed)
    require(tag == "v" + payload["version"] and payload["build_identity"] == data["source_commit"],
            "候选版本或源码身份错误")
    key = dist.publication_key(payload["files"])
    modular = key == dist.MODULAR_KEY
    signer = transport.signing_key(transport_secret, PUBLIC_KEY) if store else None
    check_release(remote, data, payload, assets, complete=False, allow_pending=modular)
    check_latest(github, data, modular=modular)
    current, etag = check_primary(store, data, signed, key)
    if modular and not remote["draft"] and not remote["prerelease"]:
        require(current == signed, "模块版在主入口切换前已公开为正式版")
    name = next(iter(assets))
    archive = directory / "package.zip"
    with archive.open("xb") as file:
        github.download(assets_by_name[name], file)
    with archive.open("rb") as file:
        require(archive.stat().st_size == assets[name]["size"]
                and hashlib.file_digest(file, "sha256").hexdigest() == assets[name]["sha256"], "整包字节与签名不一致")
    staged = dist.verify_archive(archive, payload, installed, staging=directory)
    print("已验证两层签名、原始 ZIP 和全部安装文件", file=sys.stderr, flush=True)
    transfer = None
    if store:
        objects = {item["sha256"]: item for item in payload["files"]}

        def upload(item):
            store.put_file("files/" + item["sha256"] + ".bin", staged[item["path"]], item)

        with ThreadPoolExecutor(max_workers=4) as pool:
            for _ in pool.map(upload, objects.values()):
                pass
        store.put_file(f"releases/{tag}/{name}", archive, assets[name])
        if signer:
            transfer = publish_transport(github, store, directory, payload, installed, staged, signer)

    remote = github.request(release_id)
    check_release(remote, data, payload, assets, complete=False, allow_pending=modular)
    check_latest(github, data, modular=modular)
    check_primary(store, data, signed, key)
    if remote["draft"]:
        # 新客户端通过公开正式发行列表发现模块版。验证前先以预发布状态开放固定标签。
        github.request(release_id, {"draft": False, "make_latest": "false", "prerelease": modular})
    fixed = "tags/" + tag
    check_release(github.request(fixed), data, payload, assets, complete=True, allow_pending=modular)
    dist.verify_downloads(payload, tag, assets, signed, download=public)
    print("已匿名核对固定版本全部文件、双源 ZIP 和 GitHub 清单", file=sys.stderr, flush=True)
    remote = github.request(fixed)
    check_release(remote, data, payload, assets, complete=True, allow_pending=modular)
    check_latest(github, data, modular=modular)
    if modular and current != signed:
        require(remote["prerelease"], "模块版匿名核验期间预发布状态被修改")
    if store and current != signed:
        # 最早读取的 ETag 冻结到此处。仅同一签名在途完成时跳过写入。
        if check_primary(store, data, signed, key)[0] != signed:
            store.promote(signed, etag, key)
    if store:
        require(store.current(key)[0] == signed, "R2 条件写入待核实")
    primary = f"{dist.R2}/{key}"
    require(public(primary) == signed, "R2 公开稳定入口未生效")
    if modular:
        check_latest(github, data, modular=True)
        if remote["prerelease"]:
            github.request(release_id, {"prerelease": False, "make_latest": "false"})
    elif not check_latest(github, data):
        github.request(release_id, {"make_latest": "true"})
    check_latest(github, data, final=True, modular=modular)
    confirmed = github.request(fixed)
    check_release(confirmed, data, payload, assets, complete=True)
    if modular:
        dist.check_discovery(tag, confirmed["id"], public)
    backup = f"{dist.GITHUB}/releases/download/{tag}/stable.json" if modular else dist.BACKUP_STABLE
    require(confirmed["published_at"] == remote["published_at"] and public(primary) == signed
            and public(backup) == signed, "双源稳定入口或发布时间不符")
    return proof(data, assets[name], len(payload["files"]), confirmed["published_at"], transfer=transfer, key=key)


def proof(data, archive, count, published_at, *, transfer=None, key=dist.STABLE_KEY):
    return {"schema_version": 1, "status": "published", "repository": dist.REPO, "tag": data["tag"],
            "operation": data["operation"], "release_id": data["release_id"], "source_commit": data["source_commit"],
            "stable_sha256": data["stable_sha256"], "previous_sha256": data["previous_sha256"],
            "zip_size": archive["size"], "zip_sha256": archive["sha256"], "files_verified": count,
            "published_at": published_at, "fixed_downloads_verified": True, "stable_entries_verified": True,
            "channel": key, "transport": transfer, "bridge_sha256": dist.BRIDGE_SHA256}


def audit(token=""):
    """云端只读令牌仅用于发行元数据，玩家侧发现和下载保持匿名。"""
    github = GitHub(token)
    signed = public(dist.STABLE)
    payload, _, assets = verify_channel(signed)
    tag = "v" + payload["version"]
    latest = github.request("latest")
    dist.release_metadata(latest, tag, payload["notes"], assets, complete=True)
    dist.verify_downloads(payload, tag, assets, signed, download=public)
    require(public(dist.BACKUP_STABLE) == public(dist.STABLE) == signed, "主备签名不一致")
    print(f"{tag} 公开双源只读核验通过")
    if dist.BRIDGE_SHA256 != "disabled":
        require(digest(signed) == dist.BRIDGE_SHA256, "过渡版稳定入口配置与实际不符")
        url = f"{dist.R2}/{dist.MODULAR_KEY}"
        modular = public(url, allow_missing=True)
        if modular is not None:
            payload, _, assets = verify_channel(modular)
            dist.publication_key(payload["files"])
            check_bridge(payload["version"], latest=latest)
            tag = "v" + payload["version"]
            fixed = github.request("tags/" + tag)
            dist.release_metadata(fixed, tag, payload["notes"], assets, complete=True)
            dist.check_discovery(tag, fixed["id"], public)
            dist.verify_downloads(payload, tag, assets, modular, download=public)
            require(public(url) == modular, "模块版稳定入口已变化")
            print(f"{tag} 公开模块版只读核验通过")


def main():
    require(os.environ["GITHUB_REPOSITORY"] == dist.REPO and os.environ["GITHUB_REF"] == "refs/heads/main",
            "仅支持指定发行仓库的 main 分支")
    if os.environ["GITHUB_EVENT_NAME"] in {"workflow_dispatch", "push"}:
        token = os.environ.get("AUDIT_TOKEN", "").strip()
        require(token, "缺少 GitHub 只读核验令牌")
        audit(token)
        return
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes(), object_pairs_hook=unique_object)
    require(os.environ["GITHUB_EVENT_NAME"] == "repository_dispatch" and event["action"] == EVENT
            and os.environ["GITHUB_ACTOR"] == OWNER and event["sender"]["login"] == OWNER, "发布事件来源不符")
    data = event["client_payload"]
    check_request(data)
    github = GitHub(os.environ["RELEASE_TOKEN"])
    store = None
    if data["operation"] == "publish":
        store = dist.R2Bucket({"bucket": dist.BUCKET, "endpoint": os.environ["R2_ENDPOINT"],
                               "access_key_id": os.environ["R2_ACCESS_KEY_ID"],
                               "secret_access_key": os.environ["R2_SECRET_ACCESS_KEY"]})
    with tempfile.TemporaryDirectory() as folder:
        record = publish(data, github, store, Path(folder),
                         transport_secret=os.environ.pop("TRANSPORT_PRIVATE_KEY", "") if store else "")
    record.update(run_id=int(os.environ["GITHUB_RUN_ID"]), run_attempt=int(os.environ["GITHUB_RUN_ATTEMPT"]),
                  workflow_sha=os.environ["GITHUB_SHA"])
    encoded = json.dumps(record, sort_keys=True, indent=2)
    Path("receipt.json").write_text(encoded, encoding="utf-8")
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
        summary.write("### BD2A 双源发布核验通过\n\n~~~json\n" + encoded + "\n~~~\n")


if __name__ == "__main__":
    try:
        main()
    except dist.ReleaseError as error:
        raise SystemExit(str(error)) from None
    except Exception:
        raise SystemExit("核验或传输中断。保留原候选，检查两端实际状态后再续传。") from None
