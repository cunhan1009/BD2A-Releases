"""双源共用的公开网络与校验逻辑。仅使用调用方注入的凭据，不依赖本机工具。"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
import hashlib
from http.client import HTTPException
import json
from pathlib import Path
import re
import stat
import struct
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
import zipfile

INSTALLED = "bd2-installed-release.json"
R2 = "https://updates.bd2a.cc"
BUCKET = "bd2a"
REPO = "cunhan1009/BD2A-Releases"
GITHUB = "https://github.com/" + REPO
API = "https://api.github.com/repos/" + REPO
RELEASE_LIST = API + "/releases?per_page=10"
UPLOAD = "https://uploads.github.com/repos/" + REPO
STABLE_KEY = "update/stable.json"
STABLE = R2 + "/" + STABLE_KEY
BACKUP_STABLE = GITHUB + "/releases/latest/download/stable.json"
MODULAR_KEY = "update/modular.json"
# v2.0.2 的双源签名清单保留给旧客户端，后续模块版只推进 modular.json。
BRIDGE_SHA256 = "2329079d834e45214cf0d36782521c60d2ce35e3cd7a2e465011d7adf3ca7790"
LIMIT = 1024 * 1024
AGENT = "BD2Assistant-Release/2"


class ReleaseError(RuntimeError):
    """不包含凭据、临时下载地址或本机密钥的发布错误。"""


class TransientError(ReleaseError):
    """只用于可安全重放的读取操作。"""


class RateLimitError(TransientError):
    def __init__(self, message: str, delay: int):
        super().__init__(message)
        self.delay = delay


def github_api_error(error: HTTPError, operation: str) -> ReleaseError:
    """只记录限流数字和请求编号，不输出 URL、凭据或响应正文。"""
    headers = {name.lower(): value.strip() for name, value in (error.headers or {}).items()}

    def number(name):
        value = headers.get(name, "")
        return int(value) if re.fullmatch(r"[0-9]{1,12}", value) else None

    remaining = number("x-ratelimit-remaining")
    reset = number("x-ratelimit-reset")
    after = number("retry-after")
    message = f"GitHub {operation}失败（HTTP {error.code}）"
    for name, value in (("remaining", remaining), ("reset", reset), ("retry-after", after)):
        if value is not None:
            message += f" {name}={value}"
    request_id = headers.get("x-github-request-id", "")
    if re.fullmatch(r"[A-Za-z0-9:-]{1,80}", request_id):
        message += f" request-id={request_id}"

    if remaining == 0:
        if reset is None and after is None:
            return ReleaseError(message + " 限额耗尽，未提供恢复时间")
        delay = max(1, after or 0, reset - int(time.time()) + 1 if reset is not None else 0)
    elif after is not None:
        delay = max(1, after)
    elif error.code == 429 or b"secondary rate limit" in error.read(4096).lower():
        delay = 60
    else:
        return ReleaseError(message)
    return RateLimitError(message, delay)


def channel_key(files):
    """安装签名内的路径决定发布入口，事件、参数和网络响应均不能指定任意对象名。"""
    names = {item["path"].lower() for item in files}
    modular = "resources/default.ap" in names
    if not {"bd2 assistant.exe", "update.exe"} <= names or ("default.ap" in names) == modular:
        raise ReleaseError("安装包缺少必要文件或混用资源包路径")
    for path in names:
        library = path.startswith(("modules/", "runtime/"))
        if modular:
            if (path in {"bd2 assistant.exe", "update.exe", "resources/default.ap"}
                    or path.startswith(("models/", "licenses/"))
                    or (library and path.count("/") == 1 and path.endswith(".dll"))):
                continue
        elif not library and not path.startswith("resources/"):
            continue
        raise ReleaseError("安装包文件布局与更新通道不符")
    return MODULAR_KEY if modular else STABLE_KEY


def publication_key(files):
    key = channel_key(files)
    if BRIDGE_SHA256 != "disabled" and not re.fullmatch("[0-9a-f]{64}", BRIDGE_SHA256):
        raise ReleaseError("过渡版稳定入口摘要配置无效")
    if (key == MODULAR_KEY) != (BRIDGE_SHA256 != "disabled"):
        raise ReleaseError("过渡版固定前禁止发布模块版，固定后禁止推进旧通道")
    return key


def retry_read(read):
    remaining_wait = 120
    for delay in (2, 5, None):
        try:
            return read()
        except TransientError as error:
            if delay is None:
                raise
            if isinstance(error, RateLimitError):
                delay = max(delay, error.delay)
                if delay > remaining_wait:
                    raise ReleaseError(f"{error} 建议等待 {delay} 秒，超出本次重试预算") from None
                print(f"{error}，{delay} 秒后重试读取", file=sys.stderr, flush=True)
            remaining_wait -= delay
            time.sleep(delay)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class PublicRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urlsplit(newurl)
        if target.scheme != "https" or not target.hostname or target.username or target.password:
            raise ReleaseError("公开下载跳转地址不安全")
        if req.full_url.startswith(R2 + "/") or not (
            target.hostname == "github.com" or target.hostname.endswith((".githubusercontent.com", ".blob.core.windows.net"))
            or target.hostname.endswith(".actions.githubusercontent.com")
        ) or target.port not in (443, None):
            raise ReleaseError("下载跳转离开指定的发行源")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_public(url: str, *, expected: dict | None = None, allow_missing: bool = False, progress_factory=None) -> bytes | None:
    """无凭据 GET。清单有大小上限；附件按签名长度流式验 SHA-256。"""
    if url != RELEASE_LIST and not url.startswith((R2 + "/", GITHUB + "/releases/")):
        raise ReleaseError("公开下载入口不属于发布源")
    try:
        req = Request(url, headers={"User-Agent": AGENT, "Cache-Control": "no-cache"})
        with build_opener(PublicRedirect()).open(req, timeout=90) as response:
            if response.status != 200:
                raise ReleaseError("公开下载未返回完整内容")
            if expected is None:
                data = response.read(LIMIT + 1)
                if len(data) > LIMIT:
                    raise ReleaseError("稳定清单过大")
                return data
            site = "R2" if url.startswith(R2 + "/") else "GitHub"
            label = expected.get("path") or urlsplit(url).path.rsplit("/", 1)[-1]
            progress = progress_factory and progress_factory(f"{site} 下载 {label}", expected["size"], urlsplit(response.geturl()).hostname)
            digest = hashlib.sha256()
            count = 0
            while block := response.read(1024 * 1024):
                count += len(block)
                if count > expected["size"]:
                    raise ReleaseError("公开附件超过签名大小")
                digest.update(block)
                if progress:
                    progress.update(count)
            if count < expected["size"]:
                raise TransientError("公开附件传输提前结束")
            if digest.hexdigest() != expected["sha256"]:
                raise ReleaseError("公开附件与候选大小或摘要不一致")
            if progress:
                progress.emit("校验通过")
            return None
    except HTTPError as exc:
        if allow_missing and exc.code == 404:
            return None
        if url == RELEASE_LIST and exc.code in (403, 429):
            raise github_api_error(exc, "匿名查询公开发行列表") from None
        if exc.code in (404, 408, 429, 500, 502, 503, 504):
            raise TransientError(f"公开下载暂不可用（HTTP {exc.code}）") from None
        raise ReleaseError(f"公开下载失败（HTTP {exc.code}）") from None
    except (OSError, HTTPException, URLError):
        raise TransientError("公开下载连接失败") from None


def github_binary(token: str, path: str, target, size: int, digest: str) -> None:
    """授权只给首次 API 请求，临时 CDN 跳转不转发授权头，不记录 URL。"""
    if not re.fullmatch(r"/(?:releases/assets/[1-9][0-9]*|actions/artifacts/[1-9][0-9]*/zip)", path):
        raise ReleaseError("GitHub 下载路径无效")
    accept = "application/octet-stream" if path.startswith("/releases/") else "application/vnd.github+json"

    def download():
        req = Request(API + path, headers={"User-Agent": AGENT, "Accept": accept})
        req.add_unredirected_header("Authorization", "Bearer " + token)
        target.seek(0)
        target.truncate()
        checksum = hashlib.sha256()
        try:
            with build_opener(PublicRedirect()).open(req, timeout=120) as response:
                if response.status != 200:
                    raise ReleaseError("GitHub 下载未返回完整内容")
                while block := response.read(1024 * 1024):
                    if target.tell() + len(block) > size:
                        raise ReleaseError("GitHub 文件超过预期大小")
                    checksum.update(block)
                    target.write(block)
        except HTTPError as exc:
            if exc.code in (403, 429) and exc.geturl() == req.full_url:
                raise github_api_error(exc, "下载发行附件或收据") from None
            if exc.code in (408, 429, 500, 502, 503, 504):
                raise TransientError("GitHub 下载暂不可用") from None
            raise ReleaseError(f"GitHub 下载失败（HTTP {exc.code}）") from None
        except (OSError, HTTPException):
            raise TransientError("GitHub 下载中断") from None
        if target.tell() != size:
            raise TransientError("GitHub 文件传输提前结束")
        if checksum.hexdigest() != digest:
            raise ReleaseError("GitHub 下载大小或摘要不一致")

    retry_read(download)


class R2Bucket:
    def __init__(self, cfg: dict):
        try:
            import boto3
            from botocore.config import Config
        except ImportError:
            raise ReleaseError("缺少 R2 发布依赖，请在发布虚拟环境安装 tools[release]") from None

        endpoint = cfg.get("endpoint", "")
        if (
            cfg.get("bucket") != BUCKET
            or not re.fullmatch(r"https://[0-9a-f]{32}\.r2\.cloudflarestorage\.com", endpoint)
            or not cfg.get("access_key_id")
            or not cfg.get("secret_access_key")
        ):
            raise ReleaseError("R2 发布凭据或存储桶配置无效")
        self.endpoint_host = urlsplit(endpoint).hostname
        self.s3 = boto3.client(
            "s3",
            endpoint_url=endpoint,
            region_name="auto",
            aws_access_key_id=cfg["access_key_id"],
            aws_secret_access_key=cfg["secret_access_key"],
            config=Config(
                signature_version="s3v4",
                s3={"addressing_style": "path"},
                retries={"max_attempts": 3},
                request_checksum_calculation="when_required",
                response_checksum_validation="when_required",
            ),
        )

    def current(self, key: str = STABLE_KEY) -> tuple[bytes | None, str | None]:
        from botocore.exceptions import ClientError

        try:
            result = self.s3.get_object(Bucket=BUCKET, Key=key)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in {"NoSuchKey", "404", "NotFound"}:
                return None, None
            raise ReleaseError("R2 稳定清单读取失败，请核对凭据与网络") from None
        try:
            with result["Body"] as body:
                content = body.read(LIMIT + 1)
        except Exception:
            raise ReleaseError("R2 稳定清单读取中断") from None
        if len(content) > LIMIT:
            raise ReleaseError("R2 稳定清单过大")
        self.last_modified = result.get("LastModified")
        return content, result["ETag"]

    def _matches(self, key: str, record: dict) -> bool:
        from botocore.exceptions import ClientError

        try:
            remote = self.s3.head_object(Bucket=BUCKET, Key=key)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in {"NoSuchKey", "404", "NotFound"}:
                raise ReleaseError("R2 对象查询失败，请核对桶权限") from None
            return False
        else:
            if (
                remote["ContentLength"] != record["size"]
                or remote.get("Metadata", {}).get("sha256") != record["sha256"]
            ):
                raise ReleaseError("R2 同名对象已有不同内容，已保留")
            return True

    def put_file(self, key: str, path: Path, record: dict) -> None:
        from botocore.exceptions import ClientError

        if self._matches(key, record):
            return

        try:
            with self.upload_body(path, record) as body:
                self.s3.put_object(
                    Bucket=BUCKET,
                    Key=key,
                    Body=body,
                    ContentLength=record["size"],
                    IfNoneMatch="*",
                    Metadata={"sha256": record["sha256"]},
                    CacheControl="public,max-age=31536000,immutable",
                    ContentType="application/zip" if key.endswith(".zip") else "application/octet-stream",
                )
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in {"PreconditionFailed", "412"} or not self._matches(key, record):
                raise ReleaseError("R2 对象上传失败，可续传同一候选") from None

    def upload_body(self, path, record):
        return path.open("rb")

    def promote(self, signed: bytes, etag: str | None, key: str = STABLE_KEY) -> None:
        if key != (STABLE_KEY if BRIDGE_SHA256 == "disabled" else MODULAR_KEY):
            raise ReleaseError("拒绝推进非活动的更新通道")
        condition = {"IfMatch": etag} if etag is not None else {"IfNoneMatch": "*"}
        from botocore.exceptions import BotoCoreError, ClientError

        try:
            self.s3.put_object(
                Bucket=BUCKET,
                Key=key,
                Body=signed,
                ContentType="application/json",
                CacheControl="no-store",
                **condition,
            )
        except (BotoCoreError, ClientError):
            raise ReleaseError("R2 条件写入未获确认；重新核对基线后续传原候选") from None


def release_metadata(remote: dict, tag: str, notes: str, expected: dict, *, complete: bool,
                     allow_pending: bool = False) -> set[str]:
    if (
        not isinstance(remote, dict)
        or type(remote.get("id")) is not int or remote["id"] <= 0
        or remote.get("tag_name") != tag
        or remote.get("body") != notes
        or (remote.get("prerelease") is not False and not (
            allow_pending and remote.get("prerelease") is True and remote.get("draft") is False
        ))
        or not isinstance(remote.get("assets"), list)
        or type(remote.get("draft")) is not bool
    ):
        raise ReleaseError("GitHub 同标签发行版的身份或说明不一致")
    seen = set()
    for asset in remote["assets"]:
        name = asset["name"]
        if asset.get("state") == "starter":
            raise ReleaseError("GitHub 草稿留有未完成的上传占位，请核对该附件后继续原候选")
        record = expected.get(name)
        if (
            not record
            or name in seen
            or asset.get("state") != "uploaded"
            or asset.get("size") != record["size"]
            or asset.get("digest") != "sha256:" + record["sha256"]
        ):
            raise ReleaseError("GitHub 同名或额外附件与候选不一致，已保留")
        seen.add(name)
    if complete and (remote["draft"] or seen != set(expected)):
        raise ReleaseError("GitHub 发行版尚未公开或附件不完整")
    return seen


def version_order(value: str) -> tuple[int, ...]:
    if not re.fullmatch(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}", value):
        raise ReleaseError("客户端版本号无效")
    return tuple(map(int, value.split(".")))


def check_discovery(tag, release_id, download):
    """使用与过渡版相同的匿名入口确认固定版本已可发现，拒绝被更新的正式版遮盖。"""
    entries = json.loads(download(RELEASE_LIST))
    if not isinstance(entries, list) or len(entries) > 10:
        raise ReleaseError("GitHub 公开发行列表格式无效")
    found = False
    for entry in entries:
        name = entry.get("tag_name", "")
        if entry.get("prerelease") is not False or entry.get("draft") is not False or not name.startswith("v"):
            continue
        try:
            version = version_order(name[1:])
        except ReleaseError:
            continue
        if version > version_order(tag[1:]):
            raise ReleaseError("GitHub 公开发行列表已有更高版本")
        if name == tag and entry["id"] == release_id:
            found = True
    if not found:
        raise ReleaseError("GitHub 公开发行列表尚未显示当前模块版")


def verify_downloads(payload: dict, tag: str, assets: dict, signed: bytes, *, r2_only: bool = False, download=fetch_public) -> None:
    name = urlsplit(payload["package_url"]).path.rsplit("/", 1)[1]
    pending = {item["url"]: item for item in payload["files"]}
    pending[payload["package_url"]] = assets[name]
    base = GITHUB + "/releases/download/" + tag + "/"
    if not r2_only:
        pending[base + name] = assets[name]

    def verify_one(url: str) -> None:
        download(url, expected=pending[url])

    with ThreadPoolExecutor(max_workers=4) as pool:
        for _ in pool.map(verify_one, pending):
            pass
    if not r2_only and download(base + "stable.json") != signed:
        raise ReleaseError("GitHub 固定版本清单与候选不一致")


def verify_archive(archive_path: Path, payload: dict, signed_text: bytes, *, staging: Path | None = None) -> dict[str, Path]:
    """按签名清单逐项读取，云端暂存只使用本地生成的序号，不把归档路径交给文件系统。"""
    files = {item["path"]: item for item in payload["files"]}
    staged = {}
    if len(files) != len(payload["files"]) or INSTALLED in files:
        raise ReleaseError("签名文件清单重复")
    # 打包器只生成单卷普通 ZIP。在 ZipFile 为全部条目分配内存前先限制中央目录。
    with archive_path.open("rb") as source:
        if archive_path.stat().st_size < 22 or source.read(4) != b"PK\x03\x04":
            raise ReleaseError("完整包头无效")
        source.seek(-22, 2)
        marker, disk, start, entries, count, size, offset, comment = struct.unpack("<4s4H2LH", source.read(22))
        if (marker != b"PK\x05\x06" or disk or start or comment or entries != count or count > 2049
                or size > LIMIT or size + offset != source.tell() - 22):
            raise ReleaseError("完整包中央目录异常")
    with zipfile.ZipFile(archive_path) as archive:
        names = archive.namelist()
        if len(names) != count or count != len(files) + 1 or set(names) != set(files) | {INSTALLED}:
            raise ReleaseError("完整包包含缺失、重复或额外文件")
        for index, info in enumerate(archive.infolist()):
            name = info.filename
            mode = stat.S_IFMT(info.external_attr >> 16)
            if (info.orig_filename != name or info.is_dir() or info.external_attr & 0x410
                    or mode not in (0, stat.S_IFREG) or info.flag_bits & ~0x800
                    or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    or info.extra or info.comment):
                raise ReleaseError("完整包文件类型或编码异常")
            if name == INSTALLED:
                if info.file_size != len(signed_text) or archive.read(info) != signed_text:
                    raise ReleaseError("完整包的安装身份与清单不一致")
                continue
            item = files[name]
            if info.file_size != item["size"]:
                raise ReleaseError("完整包文件大小无效")
            checksum = hashlib.sha256()
            total = 0
            with archive.open(info) as stream, ((staging / str(index)).open("xb") if staging else nullcontext()) as output:
                while block := stream.read(1024 * 1024):
                    total += len(block)
                    if total > item["size"]:
                        raise ReleaseError("完整包解压超出签名大小")
                    checksum.update(block)
                    if output:
                        output.write(block)
            if total != item["size"] or checksum.hexdigest() != item["sha256"]:
                raise ReleaseError("完整包文件与已签署摘要不一致")
            if staging:
                staged[name] = staging / str(index)
    return staged
