#!/usr/bin/env python3
"""
Dopamine-roothide CN kernel source tooling.

Why this exists
---------------
Upstream Dopamine-roothide calls grab_images() from the closed-source
libgrabkernel2.a. That library first downloads a ~72 MB metadata blob from
https://api.appledb.dev/ios/main.json.xz, then partial-zips the matching IPSW
from an Apple CDN. api.appledb.dev is unreliable from mainland China, so the
whole "Downloading Kernel" step appears to require an overseas proxy.

The firmware itself is served by updates.cdn-apple.com, which answers
206 Partial Content and is cached inside mainland China. This tool moves all
metadata work to the GitHub Actions runner (which has unrestricted network)
and ships the result inside the IPA:

  * KernelIndex.plist  - per <hw.machine>|<kern.osversion> entry with the
                          firmware URL and exact byte ranges of kernelcache /
                          sptm / txm inside that IPSW. Runtime only needs a
                          few HTTP Range requests against the Apple CDN.
  * kernelcache        - optional, fully offline build: the real files are
                          embedded in the app bundle. Upstream already checks
                          bundlePath/kernelcache, sptm.img4 and txm.img4 first,
                          so no network request happens at all.

Commands
--------
  selftest              Verify the remote-zip reader against a synthetic ZIP64 file.
  probe   --url URL     Inspect a real IPSW (uses only a few KB of traffic).
  index   --out FILE    Build a schema-3 KernelIndex.plist (single target,
                        includes SHA-256 of each downloaded kernel image).
  fullindex --out FILE  Build a schema-3 index covering every iPhone/iPad/iPod
                        and every firmware version Dopamine supports. Reads
                        only ZIP central directories (CRC32 instead of SHA-256),
                        concurrently, so thousands of IPSWs stay cheap.
  fetch   --out DIR     Download kernelcache + sptm + txm for one target
                        (fully-offline IPA mode).
  patch   --repo DIR    Idempotently patch DOEnvironmentManager.m and copy the
                        Objective-C runtime helper into the app sources.
  pack    --app DIR     Copy generated resources into the .app, re-sign and
          --out NAME     rebuild IPA/TIPA.

Only the Python standard library is required.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
import zlib
from datetime import datetime, timezone

UA = "DopamineCNKernelTool/1.0 (+GitHub Actions)"
EOCD = b"PK\x05\x06"
ZIP64_EOCD = b"PK\x06\x06"
ZIP64_LOCATOR = b"PK\x06\x07"
CENTRAL = b"PK\x01\x02"
LOCAL = b"PK\x03\x04"
MAX32 = 0xFFFFFFFF
IPSW_API = "https://api.ipsw.me/v4/device/{device}?type=ipsw"


def log(msg: str) -> None:
    print(f"[cn-kernel] {msg}", flush=True)


def die(msg: str) -> None:
    print(f"[cn-kernel] ERROR: {msg}", file=sys.stderr, flush=True)
    raise SystemExit(1)


# ---------------------------------------------------------------------------
# Remote ZIP reader (ZIP64 aware). IPSWs are 8-12 GB, so only the tail and the
# central directory are ever fetched.
# ---------------------------------------------------------------------------


class RemoteZip:
    def __init__(self, url: str, timeout: int = 60, retries: int = 3,
                 quiet: bool = False):
        self.url = url
        self.timeout = timeout
        self.retries = retries
        self.quiet = quiet
        self.size = self._probe_size()
        self._entries: dict[str, dict] | None = None

    def _request(self, start: int | None = None, length: int | None = None,
                 method: str = "GET") -> tuple[bytes, dict]:
        headers = {"User-Agent": UA, "Accept-Encoding": "identity"}
        if start is not None:
            headers["Range"] = f"bytes={start}-{start + length - 1}"
        req = urllib.request.Request(self.url, headers=headers, method=method)
        last = None
        for attempt in range(self.retries):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    chunks = []
                    while True:
                        chunk = r.read(65536)
                        if not chunk:
                            break
                        chunks.append(chunk)
                    data = b"".join(chunks)
                    if length is not None and len(data) != length:
                        raise RuntimeError(f"short range read: wanted {length}, got {len(data)}")
                    return data, dict(r.headers)
            except Exception as exc:  # URLError, IncompleteRead, timeouts, resets
                last = exc
                time.sleep(1 + attempt)
        raise RuntimeError(f"request failed after {self.retries} tries: {last}")

    def _probe_size(self) -> int:
        data, headers = self._request(0, 1)
        cr = headers.get("Content-Range") or headers.get("content-range")
        if not cr or "/" not in cr:
            # HEAD fallback
            req = urllib.request.Request(self.url, method="HEAD", headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return int(r.headers["Content-Length"])
        return int(cr.rsplit("/", 1)[1])

    def fetch(self, start: int, length: int) -> bytes:
        if length <= 0:
            return b""
        if start < 0 or start + length > self.size:
            raise ValueError(f"range {start}+{length} outside file ({self.size})")
        # Some proxies/CDN edges truncate large Range responses; 256 KiB
        # sub-ranges keep every request small and individually retryable.
        out = bytearray()
        pos = start
        while pos < start + length:
            want = min(262144, start + length - pos)
            data, _ = self._request(pos, want)
            if len(data) != want:
                raise RuntimeError(f"short range read: wanted {want}, got {len(data)}")
            out += data
            pos += want
        return bytes(out)

    def _eocd(self) -> tuple[int, int, int]:
        # EOCD + ZIP64 locator + ZIP64 EOCD fit comfortably in 64 KiB.
        tail_len = min(self.size, 65557 + 56)
        tail = self.fetch(self.size - tail_len, tail_len)
        pos = tail.rfind(EOCD)
        if pos < 0:
            raise RuntimeError("ZIP end-of-central-directory not found")
        eocd = tail[pos:pos + 22]
        if len(eocd) < 22:
            raise RuntimeError("truncated EOCD")
        (_disk, _cd_disk, _n_here, total, cd_size, cd_offset) = struct.unpack(
            "<4H2I", eocd[4:20])
        if total == 0xFFFF or cd_size == MAX32 or cd_offset == MAX32:
            loc = tail.rfind(ZIP64_LOCATOR)
            if loc < 0:
                raise RuntimeError("ZIP64 locator not found")
            if loc + 20 > len(tail):
                raise RuntimeError("truncated ZIP64 locator")
            z64_off = struct.unpack("<Q", tail[loc + 8:loc + 16])[0]
            head = self.fetch(z64_off, 56)
            if head[:4] != ZIP64_EOCD:
                raise RuntimeError("ZIP64 EOCD signature mismatch")
            total64, cd_size64, cd_offset64 = struct.unpack("<QQQ", head[32:56])
            return total64, cd_size64, cd_offset64
        return total, cd_size, cd_offset

    @staticmethod
    def _zip64_extra(extra: bytes, need: dict[str, bool]) -> dict:
        """Pull 8-byte values out of a ZIP64 extra field, in canonical order."""
        out: dict[str, int] = {}
        pos = 0
        cursor = 0
        while pos + 4 <= len(extra):
            tag, sz = struct.unpack("<HH", extra[pos:pos + 4])
            body = extra[pos + 4:pos + 4 + sz]
            pos += 4 + sz
            if tag != 0x0001:
                continue
            for key in ("uncompressed", "compressed", "offset", "disk"):
                if need.get(key) and cursor + 8 <= len(body):
                    out[key] = struct.unpack("<Q", body[cursor:cursor + 8])[0]
                    cursor += 8
                elif need.get(key) and key == "disk" and cursor + 4 <= len(body):
                    out[key] = struct.unpack("<I", body[cursor:cursor + 4])[0]
                    cursor += 4
            break
        return out

    def entries(self) -> dict[str, dict]:
        if self._entries is not None:
            return self._entries
        total, cd_size, cd_offset = self._eocd()
        if not self.quiet:
            log(f"central directory: {total} entries, {cd_size} bytes @ {cd_offset}")
        cd = self.fetch(cd_offset, cd_size)
        result: dict[str, dict] = {}
        p = 0
        for _ in range(total):
            if cd[p:p + 4] != CENTRAL or p + 46 > len(cd):
                raise RuntimeError(f"bad central directory entry at {p}")
            (flags, compression, _mtime, _mdate, crc, csize, usize,
             nlen, elen, clen, _disk, _int, _ext, hoff) = struct.unpack(
                "<4H3I5H2I", cd[p + 8:p + 46])
            name = cd[p + 46:p + 46 + nlen].decode("utf-8", "replace")
            extra = cd[p + 46 + nlen:p + 46 + nlen + elen]
            need = {"uncompressed": usize == MAX32,
                    "compressed": csize == MAX32,
                    "offset": hoff == MAX32, "disk": _disk == 0xFFFF}
            if any(need.values()):
                z64 = self._zip64_extra(extra, need)
                usize = z64.get("uncompressed", usize)
                csize = z64.get("compressed", csize)
                hoff = z64.get("offset", hoff)
            result[name] = {
                "name": name, "flags": flags, "compression": compression,
                "crc": crc, "compressed_size": csize,
                "uncompressed_size": usize, "header_offset": hoff,
            }
            p += 46 + nlen + elen + clen
        self._entries = result
        return result

    def data_offset(self, entry: dict) -> int:
        cache = getattr(self, "_offset_cache", None)
        if cache is None:
            cache = self._offset_cache = {}
        if entry["name"] in cache:
            return cache[entry["name"]]
        head = self.fetch(entry["header_offset"], 30)
        if head[:4] != LOCAL:
            raise RuntimeError(f"bad local header for {entry['name']}")
        nlen, elen = struct.unpack("<HH", head[26:30])
        offset = entry["header_offset"] + 30 + nlen + elen
        cache[entry["name"]] = offset
        return offset

    def read(self, name: str) -> bytes:
        entry = self.entries()[name]
        raw = self.fetch(self.data_offset(entry), entry["compressed_size"])
        if entry["compression"] == 0:
            return raw
        if entry["compression"] == 8:
            out = zlib.decompress(raw, -15)
            if len(out) != entry["uncompressed_size"]:
                raise RuntimeError(f"size mismatch after inflate: {name}")
            return out
        raise RuntimeError(f"unsupported compression {entry['compression']}: {name}")

    def range_of(self, name: str) -> dict:
        e = self.entries()[name]
        return {
            "path": name,
            "offset": self.data_offset(e),
            "length": e["compressed_size"],
            "compression": e["compression"],
            "uncompressedSize": e["uncompressed_size"],
            # ZIP central directory CRC of the *uncompressed* member. It lets
            # the device verify an inflated kernel without the build machine
            # ever downloading the 17 MB payload.
            "crc32": e["crc"],
        }


# ---------------------------------------------------------------------------
# Firmware discovery
# ---------------------------------------------------------------------------


def _get_json(url: str, timeout: int = 30):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def _appledb_candidates(device: str, build: str) -> tuple[list[str], str]:
    """Lightweight per-build AppleDB endpoint (a few KB, not the 72 MB blob)."""
    for os_str in ("iOS", "iPadOS"):
        url = f"https://api.appledb.dev/ios/{os_str};{build}.json"
        try:
            j = _get_json(url, timeout=15)
        except Exception as exc:
            log(f"AppleDB {os_str};{build} unavailable ({type(exc).__name__}), trying next source")
            continue
        urls: list[str] = []

        def collect(source: dict, types: tuple[str, ...]) -> None:
            if source.get("type") not in types:
                return
            if device not in (source.get("deviceMap") or []):
                return
            for link in source.get("links") or []:
                u = link.get("url", "")
                if not u.startswith("https://") or link.get("active") is False:
                    continue
                if link.get("preferred") and u not in urls:
                    urls.insert(0, u)
                elif u not in urls:
                    urls.append(u)

        for src in j.get("sources", []):
            collect(src, ("ipsw",))
        if urls:
            log(f"AppleDB resolved {build} for {device}: {urls[0][:100]}")
            return urls[:4], j.get("version", "")
    return [], ""


def resolve_firmware_url(device: str, build: str,
                         explicit: str | None) -> tuple[list[str], str]:
    """Return (candidate firmware URLs, marketing version)."""
    if explicit:
        return [explicit], "explicit"
    if not device or not build:
        die("need --firmware-url or both --device and --build")

    urls, version = _appledb_candidates(device, build)
    if urls:
        return urls, version

    url = IPSW_API.format(device=device)
    log(f"AppleDB miss, resolving firmware URL via {url}")
    try:
        j = _get_json(url, timeout=45)
    except Exception as exc:
        die(f"cannot resolve firmware for {device}/{build}: {exc}. "
            "Pass --firmware-url with a direct IPSW link instead.")
    for fw in j.get("firmwares", []):
        if fw.get("buildid", "").upper() == build.upper():
            return [fw["url"]], fw.get("version", "")
    available = ", ".join(f"{f['buildid']}({f.get('version')})"
                          for f in j.get("firmwares", [])[:12])
    die(f"build {build} not found for {device}. Recent: {available}")


_BOARDCONFIG_CACHE: dict[str, list[str]] = {}


def boardconfigs_for_device(device: str) -> list[str]:
    """Exact boardconfig(s) for a product type, from the ipsw.me catalog.

    This mapping is what makes index selection exact: a shared IPSW can
    carry several kernelcaches (e.g. A12X ipad8 + A12Z ipad8b), and only the
    BuildIdentity whose Info.DeviceClass equals this device's boardconfig
    holds the right one. Never guess from the first identity.
    """
    if device in _BOARDCONFIG_CACHE:
        return _BOARDCONFIG_CACHE[device]
    boards: list[str] = []
    try:
        j = _get_json(IPSW_API.format(device=device), timeout=30)
        for b in j.get("boards") or []:
            bc = str(b.get("boardconfig") or "").strip().lower()
            if bc and bc not in boards:
                boards.append(bc)
        bc = str(j.get("boardconfig") or "").strip().lower()
        if bc and bc not in boards:
            boards.append(bc)
    except Exception as exc:
        log(f"boardconfig lookup {device}: {type(exc).__name__}: {exc}")
    _BOARDCONFIG_CACHE[device] = boards
    return boards


def pick_kernel_names(rz: RemoteZip, device: str = "",
                      boardconfigs: list[str] | None = None) -> dict[str, str]:
    """Resolve kernelcache / SPTM / TXM for one exact device from an IPSW.

    Selection mirrors upstream libgrabkernel2: skip Research variants and
    require Info.DeviceClass == the device's boardconfig (lowercase). When
    the identity also carries Ap,ProductType it must equal the device.
    SPTM/TXM are taken from that same identity only. No match raises, so
    the caller skips the index entry and the device falls back to the L2
    runtime resolver instead of downloading another chip's kernel.
    """
    if boardconfigs is None:
        boardconfigs = boardconfigs_for_device(device) if device else []
    boardconfigs = [b.strip().lower() for b in boardconfigs if b and b.strip()]
    if not device and not boardconfigs:
        raise RuntimeError("pick_kernel_names needs a device/boardconfig; "
                           "refusing to take the first BuildIdentity")
    names = rz.entries().keys()
    manifest_name = next(
        (n for n in names if n.lower().endswith("buildmanifest.plist")), None)
    if not manifest_name:
        raise RuntimeError("BuildManifest.plist missing")
    manifest = getattr(rz, "_manifest_cache", None)
    if manifest is None:
        manifest = plistlib.loads(rz.read(manifest_name))
        rz._manifest_cache = manifest  # type: ignore[attr-defined]
    supported = manifest.get("SupportedProductTypes") or []
    if device and supported and device not in supported:
        raise RuntimeError(f"{device} not in SupportedProductTypes {supported}")
    for ident in manifest.get("BuildIdentities", []):
        info = ident.get("Info") or {}
        if str(info.get("Variant") or "").startswith("Research"):
            continue
        device_class = str(info.get("DeviceClass") or "").strip().lower()
        if boardconfigs and device_class not in boardconfigs:
            continue
        product = str(ident.get("Ap,ProductType") or "")
        if device and product and product != device:
            continue
        if not boardconfigs and not (device and product == device):
            continue
        man = ident.get("Manifest", {})
        found: dict[str, str] = {}
        for key, slot in (("KernelCache", "kernel"),
                          ("Ap,SecurePageTableMonitor", "sptm"),
                          ("Ap,TrustedExecutionMonitor", "txm")):
            path = (man.get(key) or {}).get("Info", {}).get("Path")
            if path and path in rz.entries():
                found[slot] = path
        if "kernel" not in found:
            continue
        found["manifest"] = manifest_name
        found["boardconfig"] = device_class
        return found
    raise RuntimeError(
        f"no BuildIdentity matches device={device or '?'} "
        f"boardconfig={','.join(boardconfigs) or '?'}; skipping entry (L2 fallback)")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def cmd_selftest(_args) -> None:
    """Build a local ZIP64 file and verify range parsing against a file:// URL."""
    import tempfile
    payloads = {
        "BuildManifest.plist": plistlib.dumps({
            "SupportedProductTypes": ["iPad8,9", "iPad8,11"],
            "BuildIdentities": [
                {"Ap,ProductType": "iPad8,9",
                 "Info": {"DeviceClass": "j417ap", "Variant": "Customer Erase Install (IPSW)"},
                 "Manifest": {"KernelCache": {"Info": {"Path": "kernelcache.release.wrong"}}}},
                {"Ap,ProductType": "iPad8,11",
                 "Info": {"DeviceClass": "j420ap", "Variant": "Research Customer Erase Install (IPSW)"},
                 "Manifest": {"KernelCache": {"Info": {"Path": "kernelcache.release.wrong"}}}},
                {"Ap,ProductType": "iPad8,11",
                 "Info": {"DeviceClass": "j420ap", "Variant": "Customer Erase Install (IPSW)"},
                 "Manifest": {"KernelCache": {"Info": {"Path": "kernelcache.release.test"}},
                              "Ap,SecurePageTableMonitor": {"Info": {"Path": "Firmware/sptm.im4p"}},
                              "Ap,TrustedExecutionMonitor": {"Info": {"Path": "Firmware/txm.im4p"}}}},
            ]}),
        "kernelcache.release.wrong": b"WRONG-CHIP" * 100,
        "kernelcache.release.test": bytes(range(256)) * 400,
        "Firmware/sptm.im4p": b"SPTM" * 1024,
        "Firmware/txm.im4p": b"TXM!" * 1024,
    }
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "test.ipsw")
        with zipfile.ZipFile(path, "w", allowZip64=True) as z:
            for name, data in payloads.items():
                zi = zipfile.ZipInfo(name)
                zi.compress_type = zipfile.ZIP_STORED
                z.writestr(zi, data)
        # Serve through a local HTTP server so the exact Range code path runs.
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                with open(path, "rb") as f:
                    f.seek(0, 2)
                    size = f.tell()
                rng = self.headers.get("Range", "")
                start, end = 0, size - 1
                if rng.startswith("bytes="):
                    a, _, b = rng[6:].partition("-")
                    start = int(a) if a else 0
                    end = int(b) if b else size - 1
                with open(path, "rb") as f:
                    f.seek(start)
                    body = f.read(end - start + 1)
                self.send_response(206)
                self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def do_HEAD(self):
                self.send_response(200)
                self.send_header("Content-Length", str(os.path.getsize(path)))
                self.end_headers()
            def log_message(self, *_):
                pass
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        import threading
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            url = f"http://127.0.0.1:{srv.server_port}/test.ipsw"
            rz = RemoteZip(url, timeout=10)
            assert rz.size == os.path.getsize(path), "size"
            entries = rz.entries()
            assert set(payloads) == set(entries), f"entries: {entries.keys()}"
            picked = pick_kernel_names(rz, device="iPad8,11", boardconfigs=["J420AP"])
            assert picked["kernel"] == "kernelcache.release.test", picked
            assert picked["sptm"] == "Firmware/sptm.im4p", picked
            try:
                pick_kernel_names(rz, device="iPad8,11", boardconfigs=["j999ap"])
                raise AssertionError("mismatched boardconfig must not fall back to first identity")
            except RuntimeError:
                pass
            log("selftest OK: boardconfig-exact pick skips wrong chip + Research, no first-identity fallback")
            for name, data in payloads.items():
                got = rz.read(name)
                assert got == data, f"content mismatch: {name}"
                assert rz.range_of(name)["length"] == len(data)
            log("selftest OK: ZIP central directory, ZIP64 extras, ranges and payloads verified")
        finally:
            srv.shutdown()

    supplement_payload = {
        "version": "15.7.1", "build": "19H117", "beta": False, "rc": False,
        "sources": [
            {"type": "ota", "deviceMap": ["iPad8,11"],
             "links": [{"url": "https://example.invalid/ota.zip"}]},
            {"type": "ipsw", "deviceMap": ["iPad8,11", "iPad8,5", "iPhone99,9"],
             "links": [{"url": "http://example.invalid/ipad.ipsw"},
                       {"url": "https://example.invalid/ipad.ipsw",
                        "preferred": True, "active": True}]},
        ],
    }
    rows = _appledb_supplement_rows(
        supplement_payload, "19H117", "15.7.1",
        {"iPad8,11", "iPad8,5"}, {"iPad8,5|19H117"})
    assert rows == {"iPad8,11|19H117": "https://example.invalid/ipad.ipsw"}, rows
    assert _appledb_supplement_rows(
        {**supplement_payload, "beta": True}, "19H117", "15.7.1",
        {"iPad8,11"}, set()) == {}
    assert _appledb_supplement_rows(
        supplement_payload, "19H117", "15.7", {"iPad8,11"}, set()) == {}
    log("selftest OK: AppleDB supplement adds only missing formal pairs")
    # Deflate path is covered by the real probe command; assert the primitive here.
    raw = b"hello kernelcache" * 100
    co = zlib.compressobj(6, zlib.DEFLATED, -15)
    packed = co.compress(raw) + co.flush()
    assert zlib.decompress(packed, -15) == raw
    log("selftest OK: raw-deflate inflate primitive verified")


def cmd_probe(args) -> None:
    rz = RemoteZip(args.url)
    log(f"IPSW size: {rz.size} bytes")
    boards = [args.boardconfig] if getattr(args, "boardconfig", "") else None
    names = pick_kernel_names(rz, device=getattr(args, "device", "") or "",
                              boardconfigs=boards)
    for slot, name in names.items():
        info = rz.range_of(name)
        log(f"  {slot:9s} {name}  offset={info['offset']} len={info['length']} "
            f"compression={info['compression']} raw={info['uncompressedSize']}")
    k = rz.read(names["kernel"])
    log(f"kernelcache sha256={sha256(k)} bytes={len(k)}")


def _entry_for(urls: list[str], device: str, build: str) -> dict:
    rz = RemoteZip(urls[0])
    names = pick_kernel_names(rz, device=device)
    entry: dict = {
        "firmwareURLs": urls,
        "version": "",
        "ipswSize": rz.size,
        "boardconfig": names.get("boardconfig", ""),
    }
    for slot in ("manifest", "kernel", "sptm", "txm"):
        if slot not in names:
            continue
        info = rz.range_of(names[slot])
        data = rz.read(names[slot])
        info["sha256"] = sha256(data)
        info["size"] = len(data)
        entry[slot] = info
        log(f"{device}|{build} {slot}: {info['path']} "
            f"len={info['length']} raw={info['size']} sha256={info['sha256'][:16]}...")
    return entry


# ---------------------------------------------------------------------------
# Full-coverage index (schema 3: boardconfig-exact selection)
#
# A single-target index can afford to download each 17 MB kernelcache and
# store its SHA-256. Covering every jailbreakable device cannot: thousands of
# IPSWs would mean tens of gigabytes. ZIP central directories already carry
# CRC32, method, sizes and offsets, so `fullindex` only reads the tail, the
# central directory, the tiny local headers and BuildManifest.plist. The
# device verifies the inflated payload against that CRC32 instead.
# ---------------------------------------------------------------------------

IPSW_DEVICES_API = "https://api.ipsw.me/v4/devices"


def _version_tuple(v: str) -> tuple[int, int, int]:
    nums = [int(x) for x in re.findall(r"\d+", v)[:3]]
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums[:3])  # type: ignore[return-value]


def _in_support_range(version: str) -> bool:
    """Mirror -versionSupportString in DOEnvironmentManager.m."""
    v = _version_tuple(version)
    if (15, 0, 0) <= v <= (18, 7, 1):
        return True
    if (26, 0, 0) <= v <= (26, 0, 1):  # A12/A13 PPL branch
        return True
    return False


def _catalog_devices(explicit_file: str | None) -> list[str]:
    if explicit_file:
        with open(explicit_file, encoding="utf-8") as f:
            return sorted({line.strip() for line in f
                           if line.strip() and not line.lstrip().startswith("#")})
    j = _get_json(IPSW_DEVICES_API, timeout=60)
    ids = [d["identifier"] for d in j if isinstance(d, dict)
           and str(d.get("identifier", "")).startswith(("iPhone", "iPad", "iPod"))]
    return sorted(set(ids))


def _device_targets(device: str) -> list[tuple[str, str, str, str, list[str]]]:
    """(device, build, version, IPSW URL, boardconfigs) for supported firmware."""
    j = None
    for attempt in range(3):
        try:
            j = _get_json(IPSW_API.format(device=device), timeout=45)
            break
        except Exception as exc:
            if attempt == 2:
                log(f"catalog {device}: {type(exc).__name__}")
                return []
            time.sleep(1 + attempt)
    if j is None:
        return []
    boards: list[str] = []
    for b in j.get("boards") or []:
        bc = str(b.get("boardconfig") or "").strip().lower()
        if bc and bc not in boards:
            boards.append(bc)
    bc = str(j.get("boardconfig") or "").strip().lower()
    if bc and bc not in boards:
        boards.append(bc)
    _BOARDCONFIG_CACHE[device] = boards
    out: list[tuple[str, str, str, str, list[str]]] = []
    seen: set[str] = set()
    for fw in j.get("firmwares", []):
        version = str(fw.get("version", ""))
        build = str(fw.get("buildid", ""))
        url = str(fw.get("url", ""))
        if not build or build in seen or not url.startswith("https://"):
            continue
        if not _in_support_range(version):
            continue
        seen.add(build)
        out.append((device, build, version, url, boards))
    return out



def _appledb_supplement_rows(payload, build: str, version: str,
                             devices: set[str],
                             existing: set[str]) -> dict[str, str]:
    """Missing formal <device>|<build> -> IPSW URL rows from one AppleDB
    per-build payload.

    ipsw.me's per-device catalog omits some formal combinations (e.g.
    15.7.1 / 18.6.1 for devices those releases were not pushed to, even
    though a full IPSW with that device's BuildIdentity exists). AppleDB
    registers those sources, so fullindex supplements from it. Beta/RC
    payloads and version mismatches contribute nothing, and selection
    still happens later by exact boardconfig -- a supplemented row whose
    IPSW has no matching identity is skipped, never guessed.
    """
    if not isinstance(payload, dict):
        return {}
    if payload.get("beta") or payload.get("rc"):
        return {}
    if str(payload.get("version", "")) != version:
        return {}
    payload_build = str(payload.get("build") or payload.get("uniqueBuild") or build)
    if payload_build != build:
        return {}
    rows: dict[str, str] = {}
    for source in payload.get("sources", []):
        if not isinstance(source, dict) or source.get("type") != "ipsw":
            continue
        links = [link for link in source.get("links") or []
                 if isinstance(link, dict)
                 and str(link.get("url", "")).startswith("https://")
                 and link.get("active") is not False]
        if not links:
            continue
        links.sort(key=lambda link: not link.get("preferred"))
        url = str(links[0]["url"])
        for device in source.get("deviceMap") or []:
            key = f"{device}|{build}"
            if device in devices and key not in existing and key not in rows:
                rows[key] = url
    return rows


def _appledb_build_payload(os_str: str, build: str):
    """One AppleDB per-build payload; None on 404 (wrong OS for the build)
    or after retries. Supplement failure is logged, not fatal: the
    ipsw.me targets still index, and coverage.appledbSupplement in the
    plist makes a short supplement visible instead of silent."""
    url = f"https://api.appledb.dev/ios/{os_str};{build}.json"
    last = None
    for attempt in range(3):
        try:
            return _get_json(url, timeout=25)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            last = exc
        except Exception as exc:
            last = exc
        time.sleep(1 + attempt)
    log(f"AppleDB supplement {os_str};{build} unavailable "
        f"({type(last).__name__}: {last}); continuing with ipsw.me targets")
    return None


def _appledb_extra_targets(devices: list[str],
                           targets: list[tuple[str, str, str, str, list[str]]],
                           workers: int) -> list[tuple[str, str, str, str, list[str]]]:
    """Formal pairs AppleDB registers but ipsw.me does not list per-device.

    Only builds already present in the ipsw.me targets are queried (both
    iOS and iPadOS endpoints), so the supplement can only complete known
    formal builds, never invent new ones.
    """
    from concurrent.futures import ThreadPoolExecutor

    device_set = set(devices)
    existing = {f"{device}|{build}" for device, build, _v, _u, _b in targets}
    builds: dict[str, str] = {}
    for _device, build, version, _url, _boards in targets:
        builds.setdefault(build, version)
    jobs = [(os_str, build, version)
            for build, version in sorted(builds.items())
            for os_str in ("iOS", "iPadOS")]

    def fetch(job):
        os_str, build, version = job
        payload = _appledb_build_payload(os_str, build)
        rows = (_appledb_supplement_rows(payload, build, version,
                                         device_set, existing)
                if payload else {})
        return build, version, rows

    found: dict[str, tuple[str, str, str]] = {}
    with ThreadPoolExecutor(max_workers=max(1, min(16, workers))) as pool:
        for build, version, rows in pool.map(fetch, jobs):
            for key, url in rows.items():
                found.setdefault(key, (build, version, url))
    extra = []
    for key in sorted(found):
        device = key.split("|", 1)[0]
        build, version, url = found[key]
        boards = _BOARDCONFIG_CACHE.get(device) or boardconfigs_for_device(device)
        extra.append((device, build, version, url, boards))
    return extra

_RZ_CACHE: dict[str, RemoteZip] = {}
_RZ_CACHE_LOCK = None


def _remote_zip_cached(url: str, timeout: int) -> RemoteZip:
    # Many devices share one IPSW; probing its central directory once per
    # URL instead of once per device keeps fullindex tractable.
    global _RZ_CACHE_LOCK
    import threading
    if _RZ_CACHE_LOCK is None:
        _RZ_CACHE_LOCK = threading.Lock()
    with _RZ_CACHE_LOCK:
        rz = _RZ_CACHE.get(url)
    if rz is not None:
        return rz
    rz = RemoteZip(url, timeout=timeout, retries=4, quiet=True)
    rz.entries()
    with _RZ_CACHE_LOCK:
        return _RZ_CACHE.setdefault(url, rz)


def _entry_for_fast(urls: list[str], device: str, build: str,
                    timeout: int = 25,
                    boardconfigs: list[str] | None = None) -> dict:
    rz = _remote_zip_cached(urls[0], timeout)
    names = pick_kernel_names(rz, device=device, boardconfigs=boardconfigs)
    entry: dict = {"firmwareURLs": urls, "ipswSize": rz.size,
                   "boardconfig": names.get("boardconfig", "")}
    for slot in ("kernel", "sptm", "txm"):
        if slot in names:
            entry[slot] = rz.range_of(names[slot])
    if "kernel" not in entry:
        raise RuntimeError("kernelcache member missing")
    return entry


def cmd_fullindex(args) -> None:
    from concurrent.futures import ThreadPoolExecutor, as_completed

    devices = _catalog_devices(args.devices)
    if args.device_limit:
        devices = devices[:args.device_limit]
    log(f"catalog: {len(devices)} iOS/iPadOS device identifiers")

    targets: list[tuple[str, str, str, str, list[str]]] = []
    with ThreadPoolExecutor(max_workers=min(16, args.workers)) as pool:
        for rows in pool.map(_device_targets, devices):
            targets.extend(rows)
    log(f"firmware pairs inside Dopamine's supported versions: {len(targets)}")
    if not targets:
        die("no firmware pairs found; check network access to api.ipsw.me")
    ipsw_me_pairs = len(targets)
    extra = _appledb_extra_targets(devices, targets, args.workers)
    if extra:
        targets.extend(extra)
        log(f"AppleDB supplement: +{len(extra)} formal firmware pairs "
            f"ipsw.me does not list per-device (total {len(targets)})")
    else:
        log("AppleDB supplement: no extra formal firmware pairs")
    if args.limit:
        targets = targets[:args.limit]

    entries: dict[str, dict] = {}
    skipped: list[tuple[str, str]] = []

    def work(item: tuple[str, str, str, str, list[str]]):
        device, build, version, url, boards = item
        key = f"{device}|{build}"
        try:
            entry = _entry_for_fast([url], device, build, timeout=args.timeout, boardconfigs=boards)
            entry["version"] = version
            return key, entry, None
        except Exception as exc:
            return key, None, f"{type(exc).__name__}: {exc}"

    done = 0
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = [pool.submit(work, t) for t in targets]
        for future in as_completed(futures):
            key, entry, err = future.result()
            done += 1
            if entry:
                entries[key] = entry
            else:
                skipped.append((key, err or "unknown"))
            if done % 100 == 0 or done == len(targets):
                log(f"progress {done}/{len(targets)} ok={len(entries)} "
                    f"skipped={len(skipped)}")

    if not entries:
        die("no IPSW could be indexed; Apple CDN may be unreachable")
    doc = {
        "schema": 3,
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "source": "ipsw.me device catalog + AppleDB per-build supplement + Apple CDN ZIP central directories",
        "coverage": {
            "devices": len(devices),
            "firmwarePairs": len(targets),
            "ipswMePairs": ipsw_me_pairs,
            "appledbSupplement": len(extra),
            "entries": len(entries),
            "skipped": len(skipped),
        },
        "entries": entries,
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "wb") as f:
        plistlib.dump(doc, f, fmt=plistlib.FMT_XML, sort_keys=True)
    log(f"wrote {args.out} ({os.path.getsize(args.out)} bytes, "
        f"{len(entries)} entries covering {len(devices)} device identifiers)")
    for key, err in skipped[:15]:
        log(f"  skipped {key}: {err[:150]}")


def _load_targets(args) -> list[tuple[str, str, str | None]]:
    """Return [(device, build, explicit_url), ...]."""
    out = []
    if args.targets:
        for line in open(args.targets, encoding="utf-8"):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split("|")]
            if len(parts) < 2:
                die(f"bad target line: {line}")
            out.append((parts[0], parts[1], parts[2] if len(parts) > 2 else None))
    if args.firmware_url or args.device:
        out.append((args.device or args.target_device or "iPhone15,3",
                    args.build or "", args.firmware_url))
    if not out:
        die("no targets: pass --targets FILE or --firmware-url/--device+--build")
    return out


def infer_build_from_url(url: str) -> str:
    """iPhone15,3_17.3.1_21D61_Restore.ipsw -> 21D61."""
    m = re.search(r"_(\d{2}[A-Z]\d{1,4}[a-z]?)_", url)
    return m.group(1) if m else ""


def cmd_index(args) -> None:
    targets = _load_targets(args)
    entries = {}
    for device, build, explicit in targets:
        if not build and explicit:
            build = infer_build_from_url(explicit)
            if build:
                log(f"inferred build {build} from explicit IPSW URL")
        if not build:
            die(f"missing build for {device}: the runtime key must be "
                "<hw.machine>|<kern.osversion>, so a real build is required")
        urls, version = resolve_firmware_url(device, build, explicit)
        log(f"indexing {device}|{build} -> {urls[0]}")
        e = _entry_for(urls, device, build)
        e["version"] = version
        entries[f"{device}|{build}"] = e
    doc = {
        "schema": 3,
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "source": "AppleDB per-build endpoint + ipsw.me fallback (resolved at build time)",
        "entries": entries,
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "wb") as f:
        plistlib.dump(doc, f, fmt=plistlib.FMT_XML, sort_keys=True)
    log(f"wrote {args.out} ({os.path.getsize(args.out)} bytes, {len(entries)} entries)")


def cmd_fetch(args) -> None:
    device, build, explicit = _load_targets(args)[0]
    urls, _ = resolve_firmware_url(device, build, explicit)
    rz = RemoteZip(urls[0])
    names = pick_kernel_names(rz, device=device)
    os.makedirs(args.out, exist_ok=True)
    # Bundle names match upstream after cmd_patch adds .im4p lookups to
    # -accessibleSPTMPath / -accessibleTXMPath. IPSW members are IM4P payloads,
    # so keeping that name avoids any XPF format sniffing ambiguity.
    mapping = {"kernel": "kernelcache", "sptm": "sptm.im4p", "txm": "txm.im4p"}
    for slot, dest in mapping.items():
        if slot not in names:
            log(f"skip {slot}: not present in this IPSW")
            continue
        data = rz.read(names[slot])
        path = os.path.join(args.out, dest)
        with open(path, "wb") as f:
            f.write(data)
        log(f"wrote {path} ({len(data)} bytes, sha256={sha256(data)})")


PATCH_BEGIN = "// >>> CN-KERNEL-SOURCE (managed by Tools/cn_kernel.py) >>>"
PATCH_END = "// <<< CN-KERNEL-SOURCE <<<"

IMPORT_LINE = '#import "DO_CN_KernelSource.h"'

OLD_BLOCK = '''        [[DOUIManager sharedInstance] sendLog:@"Downloading Kernel" debug:NO];
        NSString *kernelcachePath = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/kernelcache"];
        if (![[NSFileManager defaultManager] fileExistsAtPath:kernelcachePath]) {
            if (grab_images([NSHomeDirectory() stringByAppendingPathComponent:@"Documents"]) == false) return nil;
        }
        return kernelcachePath;'''

SPTM_OLD = '''    NSString *sptmInAppPath = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"sptm.img4"];
    if ([[NSFileManager defaultManager] fileExistsAtPath:sptmInAppPath]) {
        return sptmInAppPath;
    }'''

SPTM_NEW = SPTM_OLD + '''
    
    NSString *sptmIm4pInAppPath = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"sptm.im4p"];
    if ([[NSFileManager defaultManager] fileExistsAtPath:sptmIm4pInAppPath]) {
        return sptmIm4pInAppPath;
    }'''

TXM_OLD = '''    NSString *txmInAppPath = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"txm.img4"];
    if ([[NSFileManager defaultManager] fileExistsAtPath:txmInAppPath]) {
        return txmInAppPath;
    }'''

TXM_NEW = TXM_OLD + '''
    
    NSString *txmIm4pInAppPath = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"txm.im4p"];
    if ([[NSFileManager defaultManager] fileExistsAtPath:txmIm4pInAppPath]) {
        return txmIm4pInAppPath;
    }'''

NEW_BLOCK = '''        NSString *documentsDir = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
        NSString *kernelcachePath = [documentsDir stringByAppendingPathComponent:@"kernelcache"];
        // Schema-3 cache validation: a kernelcache left by the old
        // first-identity index may be another chip's kernel. Only reuse it
        // when its meta / index CRC proves it matches this device+build.
        if (DOCNValidateCachedKernel(documentsDir)) return kernelcachePath;

        // L1: metadata was resolved at build time; only Apple CDN Range
        // requests are needed. L2 = hardened grab_images() runtime resolve.
        [[DOUIManager sharedInstance] sendLog:@"Downloading Kernel (CN hybrid L1)" debug:NO];
        if (DOCNTryIndexDownload(documentsDir)) {
            if ([[NSFileManager defaultManager] fileExistsAtPath:kernelcachePath]) return kernelcachePath;
        }
        [[DOUIManager sharedInstance] sendLog:@"Falling back to hardened runtime resolve (L2)" debug:NO];
        if (grab_images(documentsDir) == false) return nil;
        DOCNWriteCacheMeta(documentsDir);
        return kernelcachePath;'''


def cmd_patch(args) -> None:
    here = os.path.dirname(os.path.abspath(__file__))
    repo = os.path.abspath(args.repo)
    target_dir = os.path.join(repo, "Application", "Dopamine", "Jailbreak")
    target = os.path.join(target_dir, "DOEnvironmentManager.m")
    if not os.path.isfile(target):
        die(f"not a Dopamine-roothide checkout: missing {target}")
    # Preserve the file's exact line endings; upstream uses LF and a plain
    # text-mode write on Windows would turn the whole file into a CRLF diff.
    with open(target, "r", encoding="utf-8", newline="") as f:
        src = f.read()

    newline = "\r\n" if "\r\n" in src else "\n"

    def adapt(text):
        """Match the checkout's line endings (CI uses LF, Windows may use CRLF)."""
        return text.replace("\r\n", "\n").replace("\n", newline)

    if PATCH_BEGIN in src:
        log("DOEnvironmentManager.m already patched (idempotent)")
    else:
        # 1) inject the #import right after the libgrabkernel2 import
        anchor = "#import <libgrabkernel2/libgrabkernel2.h>"
        if anchor not in src:
            die(f"cannot find import anchor: {anchor}")
        src = src.replace(anchor, anchor + newline + IMPORT_LINE, 1)
        # 2) replace the download block
        if adapt(OLD_BLOCK) not in src:
            die("download block does not match upstream 3.x; inspect "
                "-accessibleKernelPath in DOEnvironmentManager.m manually")
        src = src.replace(adapt(OLD_BLOCK),
                          adapt(PATCH_BEGIN + "\n" + NEW_BLOCK + "\n" + PATCH_END), 1)
        # 3) let the app bundle carry IM4P payloads under their native name,
        #    exactly like grab_images() writes them into Documents.
        for label, old, new in (("accessibleSPTMPath", SPTM_OLD, SPTM_NEW),
                                ("accessibleTXMPath", TXM_OLD, TXM_NEW)):
            if adapt(old) not in src:
                die(f"{label} block does not match upstream 3.x; inspect it manually")
            src = src.replace(adapt(old), adapt(new), 1)
        with open(target, "w", encoding="utf-8", newline="") as f:
            f.write(src)
        log("patched DOEnvironmentManager.m (import + 3 accessible*Path methods)")

    # The helper is a header with a fully inline implementation, so Xcode's
    # project file needs no modification (no new compile source / no new link).
    header_src = os.path.join(here, "DO_CN_KernelSource.h")
    header_dst = os.path.join(target_dir, "DO_CN_KernelSource.h")
    shutil.copyfile(header_src, header_dst)
    log(f"installed {header_dst}")
    log("patch complete: no .xcodeproj / pbxproj changes required")


def cmd_pack(args) -> None:
    app = os.path.abspath(args.app)
    if not os.path.isdir(app):
        die(f"app bundle not found: {app}")
    copied = []
    for item in args.resources:
        src = os.path.abspath(item)
        if os.path.isdir(src):
            for name in os.listdir(src):
                s = os.path.join(src, name)
                if os.path.isfile(s):
                    shutil.copy2(s, os.path.join(app, name))
                    copied.append(name)
        elif os.path.isfile(src):
            shutil.copy2(src, os.path.join(app, os.path.basename(src)))
            copied.append(os.path.basename(src))
    log(f"copied into bundle: {', '.join(copied) or '(none)'}")

    entitlements = os.path.abspath(args.entitlements)
    exe = os.path.join(app, "Dopamine")
    subprocess.run(["xattr", "-rc", app], check=True)
    subprocess.run(["ldid", f"-S{entitlements}", exe], check=True)
    subprocess.run(["ldid", "-s", app], check=True)

    work = os.path.dirname(app)
    payload = os.path.join(work, "Payload")
    shutil.rmtree(payload, ignore_errors=True)
    os.makedirs(payload)
    shutil.copytree(app, os.path.join(payload, "Dopamine.app"), symlinks=True)
    ipa = os.path.abspath(args.out)
    tipa = os.path.splitext(ipa)[0] + ".tipa"
    for out in (ipa, tipa):
        if os.path.exists(out):
            os.remove(out)
    subprocess.run(["zip", "-qAr", ipa, "Payload"], cwd=work, check=True)
    shutil.copyfile(ipa, tipa)
    shutil.rmtree(payload, ignore_errors=True)
    log(f"wrote {ipa} ({os.path.getsize(ipa)} bytes)")
    log(f"wrote {tipa}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("selftest")

    p = sub.add_parser("probe")
    p.add_argument("--url", required=True)
    p.add_argument("--device", default="", help="exact product type, e.g. iPad8,11")
    p.add_argument("--boardconfig", default="", help="exact boardconfig, e.g. j420ap")

    p = sub.add_parser("index")
    p.add_argument("--out", required=True)
    p.add_argument("--targets", help="file with lines: DEVICE|BUILD[|IPSW_URL]")
    p.add_argument("--device")
    p.add_argument("--build")
    p.add_argument("--firmware-url")
    p.add_argument("--target-device", help="device key when using --firmware-url")

    p = sub.add_parser("fetch")
    p.add_argument("--out", required=True)
    p.add_argument("--targets")
    p.add_argument("--device")
    p.add_argument("--build")
    p.add_argument("--firmware-url")
    p.add_argument("--target-device")

    p = sub.add_parser("fullindex")
    p.add_argument("--out", required=True)
    p.add_argument("--workers", type=int, default=32,
                   help="concurrent IPSW central-directory probes")
    p.add_argument("--timeout", type=int, default=25,
                   help="per-request timeout for one IPSW probe")
    p.add_argument("--limit", type=int, default=0,
                   help="debug: only the first N firmware pairs")
    p.add_argument("--device-limit", type=int, default=0,
                   help="debug: only the first N device identifiers")
    p.add_argument("--devices", help="optional file with device identifiers")

    p = sub.add_parser("patch")
    p.add_argument("--repo", required=True)

    p = sub.add_parser("pack")
    p.add_argument("--app", required=True)
    p.add_argument("--resources", nargs="*", default=[])
    p.add_argument("--entitlements", required=True)
    p.add_argument("--out", required=True)

    args = ap.parse_args()
    {"selftest": cmd_selftest, "probe": cmd_probe, "index": cmd_index,
     "fullindex": cmd_fullindex, "fetch": cmd_fetch, "patch": cmd_patch,
     "pack": cmd_pack}[args.cmd](args)


if __name__ == "__main__":
    main()
