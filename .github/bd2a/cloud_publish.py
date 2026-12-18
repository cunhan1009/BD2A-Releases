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
import sys
import tempfile
from urllib.error import HTTPError
from urllib.request import Request, build_opener

if __package__:
    from . import distribution as dist
else:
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


def verified_payload(signed):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    envelope = parse(signed)
    require(len(envelope) == 3 and envelope["schema_version"] == 1
            and re.fullmatch("[0-9a-f]{128}", envelope["signature_hex"]), "签名封装错误")
    payload = base64.b64decode(envelope["payload_base64"], validate=True)
    blob = bytes.fromhex(PUBLIC_KEY)
    require(len(blob) == 72 and blob[:8] == b"ECS1\x20\x00\x00\x00", "更新公钥格式错误")
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + blob[8:])
    raw = bytes.fromhex(envelope["signature_hex"])
    signature = utils.encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    try:
        key.verify(signature, b"bd2-assistant.update.v1\n" + payload, ec.ECDSA(hashes.SHA256()))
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
    require(total <= 20 << 30 and {"bd2 assistant.exe", "update.exe", "default.ap"} <= names,
            "安装包缺少必要文件或解压总量过大")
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
            req = Request(dist.API + "/releases/" + path, headers=headers, method="PATCH" if fields else "GET",
                          data=json.dumps(fields).encode() if fields else None)
            try:
                with build_opener(dist.NoRedirect()).open(req, timeout=45) as response:
                    require(response.status == 200, "GitHub 发行接口响应异常")
                    return json.load(response)
            except HTTPError as exc:
                if missing and exc.code == 404:
                    return None
                if exc.code in (408, 429, 500, 502, 503, 504):
                    raise dist.TransientError("GitHub 发行接口暂时不可用") from None
                raise dist.ReleaseError(f"GitHub 发行接口失败（HTTP {exc.code}）") from None
            except (OSError, HTTPException):
                raise dist.TransientError("GitHub 发行接口连接中断") from None

        # PATCH 结果不明时交由同候选重跑，不能对已变化的 Latest 盲目重放。
        return send() if fields else dist.retry_read(send)

    def download(self, asset, output):
        dist.github_binary(self.token, f'/releases/assets/{asset["id"]}', output, asset["size"], asset["digest"][7:])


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


def check_latest(github, data, *, final=False):
    latest = github.request("latest", missing=True)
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


def check_release(remote, data, payload, assets, *, complete):
    require(remote["id"] == data["release_id"] and remote["name"] == "BD2A " + data["tag"]
            and remote["target_commitish"] == "main", "发行版 ID、标题或目标不一致")
    seen = dist.release_metadata(remote, data["tag"], payload["notes"], assets, complete=complete)
    require(seen == set(assets), "草稿附件不完整")
    if complete:
        require(datetime.fromisoformat(remote["published_at"].replace("Z", "+00:00")).utcoffset() is not None,
                "发行版发布时间无效")


def check_primary(store, data, signed):
    if store is None:
        require(public(dist.STABLE) == signed, "补同步只允许 R2 当前签名版本")
        return signed, None
    current, etag = store.current()
    if current != signed:
        require((digest(current) if current is not None else None) == data["previous_sha256"], "R2 基线已变化")
        if current is not None:
            old, _, _ = verify_channel(current)
            require(etag and dist.version_order(old["version"]) < dist.version_order(data["tag"][1:]),
                    "R2 禁止同版本替换或降级")
    return current, etag


def publish(data, github, store, directory):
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
    check_release(remote, data, payload, assets, complete=False)
    check_latest(github, data)
    current, etag = check_primary(store, data, signed)
    name = next(iter(assets))
    archive = directory / "package.zip"
    with archive.open("xb") as file:
        github.download(assets_by_name[name], file)
    with archive.open("rb") as file:
        require(archive.stat().st_size == assets[name]["size"]
                and hashlib.file_digest(file, "sha256").hexdigest() == assets[name]["sha256"], "整包字节与签名不一致")
    staged = dist.verify_archive(archive, payload, installed, staging=directory)
    print("已验证两层签名、原始 ZIP 和全部安装文件", file=sys.stderr, flush=True)
    if store:
        objects = {item["sha256"]: item for item in payload["files"]}

        def upload(item):
            store.put_file("files/" + item["sha256"] + ".bin", staged[item["path"]], item)

        with ThreadPoolExecutor(max_workers=4) as pool:
            for _ in pool.map(upload, objects.values()):
                pass
        store.put_file(f"releases/{tag}/{name}", archive, assets[name])

    remote = github.request(release_id)
    check_release(remote, data, payload, assets, complete=False)
    check_latest(github, data)
    check_primary(store, data, signed)
    if remote["draft"]:
        github.request(release_id, {"draft": False, "make_latest": "false"})
    fixed = "tags/" + tag
    check_release(github.request(fixed), data, payload, assets, complete=True)
    dist.verify_downloads(payload, tag, assets, signed, download=public)
    print("已匿名核对固定版本全部文件、双源 ZIP 和 GitHub 清单", file=sys.stderr, flush=True)
    remote = github.request(fixed)
    check_release(remote, data, payload, assets, complete=True)
    check_latest(github, data)
    if store and current != signed:
        # 最早读取的 ETag 冻结到此处。仅同一签名在途完成时跳过写入。
        if check_primary(store, data, signed)[0] != signed:
            store.promote(signed, etag)
    if store:
        require(store.current()[0] == signed, "R2 条件写入待核实")
    require(public(dist.STABLE) == signed, "R2 公开稳定入口未生效")
    if not check_latest(github, data):
        github.request(release_id, {"make_latest": "true"})
    check_latest(github, data, final=True)
    confirmed = github.request(fixed)
    check_release(confirmed, data, payload, assets, complete=True)
    require(confirmed["published_at"] == remote["published_at"] and public(dist.STABLE) == signed
            and public(dist.BACKUP_STABLE) == signed, "双源稳定入口或发布时间不符")
    return proof(data, assets[name], len(payload["files"]), confirmed["published_at"])


def proof(data, archive, count, published_at):
    return {"schema_version": 1, "status": "published", "repository": dist.REPO, "tag": data["tag"],
            "operation": data["operation"], "release_id": data["release_id"], "source_commit": data["source_commit"],
            "stable_sha256": data["stable_sha256"], "previous_sha256": data["previous_sha256"],
            "zip_size": archive["size"], "zip_sha256": archive["sha256"], "files_verified": count,
            "published_at": published_at, "fixed_downloads_verified": True, "stable_entries_verified": True}


def audit():
    """手工或模板变动只复核当前公开版本，不接收候选和凭据。"""
    signed = public(dist.STABLE)
    payload, _, assets = verify_channel(signed)
    tag = "v" + payload["version"]
    latest = GitHub("").request("latest")
    dist.release_metadata(latest, tag, payload["notes"], assets, complete=True)
    dist.verify_downloads(payload, tag, assets, signed, download=public)
    require(public(dist.BACKUP_STABLE) == public(dist.STABLE) == signed, "主备签名不一致")
    print(f"{tag} 公开双源只读核验通过")


def main():
    require(os.environ["GITHUB_REPOSITORY"] == dist.REPO and os.environ["GITHUB_REF"] == "refs/heads/main",
            "仅支持指定发行仓库的 main 分支")
    if os.environ["GITHUB_EVENT_NAME"] in {"workflow_dispatch", "push"}:
        audit()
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
        record = publish(data, github, store, Path(folder))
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
