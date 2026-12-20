#!/usr/bin/env python3
"""disk-cleaner - find what macOS lumps into "System Data", size it, say what is safe to delete.

Report-only by default. `--clean` offers deletions one item at a time, with confirmation.
No third-party dependencies; Python 3.9+.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from typing import Callable, Dict, List, Optional, Tuple

HOME = os.path.expanduser("~")
NOW = time.time()
DAY = 86400

SAFE, REGEN, KEEP, CHECK = "safe", "regen", "keep", "check"
VERDICT_LABEL = {
    SAFE: "safe to delete",
    REGEN: "regenerable, slow",
    KEEP: "keep",
    CHECK: "check manually",
}
VERDICT_ORDER = [SAFE, REGEN, CHECK, KEEP]
CATEGORIES = {
    "hf": "Hugging Face cache (~/.cache/huggingface)",
    "models": "Local model folders (~/models)",
    "xcode": "Xcode: simulators, runtimes, DerivedData, DeviceSupport",
    "caches": "Package / tool caches and ~/Library/Caches",
    "vm": "VMs and local-model runtimes (colima, lima, docker, ollama, omlx)",
    "system": "APFS local snapshots, Trash, temp, iOS backups",
    "worktrees": "Claude Code git worktrees (<repo>/.claude/worktrees/*) left behind by parallel sessions",
    "other": "Generic pass: biggest hidden folders in ~ and ~/Library not covered above",
}
# Never offered for deletion, whatever else happens.
PROTECTED_NAMES = {"token", "stored_tokens"}


# --------------------------------------------------------------------------- data model

@dataclass
class Item:
    path: str
    category: str
    verdict: str
    reason: str
    kind: str = ""                     # short label, e.g. "HF model", "simulator"
    size: Optional[int] = None         # bytes we think deleting frees
    du_size: Optional[int] = None      # plain allocated size (du), when it differs
    measure: str = "du"                # du | clone | given | none
    upper_bound: bool = False          # size may overstate what is freed (APFS clones)
    partial: bool = False              # some files unreadable; size is a lower bound
    error: str = ""
    last_used: Optional[float] = None
    clean_cmd: Optional[List[str]] = None   # preferred tool command; None => remove the path
    can_clean: bool = True
    hint: str = ""                     # manual command when can_clean is False
    label: str = ""                    # display name instead of the path

    @property
    def short(self) -> str:
        return self.label or tildify(self.path)


def tildify(p: str) -> str:
    return "~" + p[len(HOME):] if p == HOME or p.startswith(HOME + "/") else p


def H(*parts: str) -> str:
    return os.path.join(HOME, *parts)


def human(n: Optional[int]) -> str:
    if n is None:
        return "?"
    f = float(n)
    for unit in ("B", "K", "M", "G", "T"):
        if f < 1024 or unit == "T":
            return (f"{f:.0f}{unit}" if unit in ("B", "K") or f >= 100 else f"{f:.1f}{unit}")
        f /= 1024
    return str(n)


def parse_size(s: str) -> int:
    m = re.fullmatch(r"\s*([\d.]+)\s*([kmgt]?)b?\s*", s.lower())
    if not m:
        raise argparse.ArgumentTypeError(f"bad size: {s!r} (use e.g. 500M, 2G)")
    mult = {"": 1, "k": 1 << 10, "m": 1 << 20, "g": 1 << 30, "t": 1 << 40}[m.group(2)]
    return int(float(m.group(1)) * mult)


def isdir(p: str) -> bool:
    try:
        return os.path.isdir(p) and not os.path.islink(p)
    except OSError:
        return False


def listdir(p: str) -> List[str]:
    try:
        return sorted(os.path.join(p, n) for n in os.listdir(p))
    except OSError:
        return []


def run(cmd: List[str], timeout: int = 60) -> Tuple[int, str, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, "", str(e)


def have(tool: str) -> bool:
    return shutil.which(tool) is not None


# --------------------------------------------------------------------------- measuring

def du_size(path: str) -> Tuple[Optional[int], bool, str]:
    """Allocated bytes via `du -skx` (hard links counted once, never crosses into other mounts -
    e.g. ~/Library/Developer/CoreDevice/DeviceFS is a virtual FSKit mount that would otherwise
    double-count simulator data). Returns (bytes, partial, error)."""
    try:
        r = subprocess.run(["du", "-skx", path], capture_output=True, text=True)
    except OSError as e:
        return None, False, str(e)
    partial = False
    err = ""
    if r.stderr:
        if "Operation not permitted" in r.stderr or "Permission denied" in r.stderr:
            partial = True
            err = "some files unreadable (grant Full Disk Access to your terminal for exact numbers)"
        else:
            err = r.stderr.strip().splitlines()[-1][:120]
    try:
        kb = int(r.stdout.split()[0])
    except (IndexError, ValueError):
        return None, partial, err or "du failed"
    return kb * 1024, partial, err


# getattrlist(2) with ATTR_CMNEXT_PRIVATESIZE: the bytes of a file NOT shared with any APFS
# clone. Summing that over a tree tells what deleting the tree actually frees, which `du`
# cannot: simulator devices are clones of their runtime, so du over-counts them ~3x.
class _AttrList(ctypes.Structure):
    _fields_ = [("bitmapcount", ctypes.c_ushort), ("reserved", ctypes.c_uint16),
                ("commonattr", ctypes.c_uint32), ("volattr", ctypes.c_uint32),
                ("dirattr", ctypes.c_uint32), ("fileattr", ctypes.c_uint32),
                ("forkattr", ctypes.c_uint32)]


_ATTR_CMN_RETURNED_ATTRS = 0x80000000
_ATTR_CMN_FILEID = 0x02000000
_ATTR_FILE_LINKCOUNT = 0x00000001
_ATTR_FILE_ALLOCSIZE = 0x00000004
_ATTR_CMNEXT_PRIVATESIZE = 0x00000008
_FSOPT_NOFOLLOW = 0x1
_FSOPT_PACK_INVAL_ATTRS = 0x8
_FSOPT_ATTR_CMN_EXTENDED = 0x20

try:
    _libc = ctypes.CDLL(None, use_errno=True)
    _getattrlist = _libc.getattrlist
    _getattrlist.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_void_p,
                             ctypes.c_size_t, ctypes.c_uint32]
    _getattrlist.restype = ctypes.c_int
except (OSError, AttributeError):
    _getattrlist = None


def clone_aware_size(path: str, progress: Optional[Callable[[int], None]] = None
                     ) -> Tuple[Optional[int], Optional[int], bool, str]:
    """Walk `path`; return (private_bytes, allocated_bytes, partial, error)."""
    if _getattrlist is None or sys.platform != "darwin":
        s, partial, err = du_size(path)
        return s, s, partial, err
    al = _AttrList(5, 0, _ATTR_CMN_RETURNED_ATTRS | _ATTR_CMN_FILEID, 0, 0,
                   _ATTR_FILE_LINKCOUNT | _ATTR_FILE_ALLOCSIZE, _ATTR_CMNEXT_PRIVATESIZE)
    buf = ctypes.create_string_buffer(128)
    opts = _FSOPT_NOFOLLOW | _FSOPT_PACK_INVAL_ATTRS | _FSOPT_ATTR_CMN_EXTENDED
    alp = ctypes.byref(al)
    private = alloc = 0
    partial = False
    seen_links = set()
    n = 0
    try:
        root_dev = os.lstat(path).st_dev
    except OSError as e:
        return None, None, False, str(e)
    stack = [path]
    while stack:
        d = stack.pop()
        try:
            if os.lstat(d).st_dev != root_dev:   # another mount (virtual FS etc.): skip
                continue
        except OSError:
            continue
        try:
            it = os.scandir(d)
        except PermissionError:
            partial = True
            continue
        except OSError:
            continue
        with it:
            for e in it:
                try:
                    if e.is_dir(follow_symlinks=False):
                        stack.append(e.path)
                        continue
                    if e.is_symlink():
                        continue
                except OSError:
                    continue
                if _getattrlist(os.fsencode(e.path), alp, buf, 128, opts) != 0:
                    partial = True
                    continue
                # layout: u32 len | attribute_set_t (5*u32) | fileid u64 | linkcount u32 |
                #         allocsize off_t | privatesize off_t   (4-byte packed)
                fileid, nlink, asize, psize = struct.unpack_from("=QIqq", buf, 24)
                if nlink > 1:
                    if fileid in seen_links:
                        continue
                    seen_links.add(fileid)
                alloc += asize
                private += psize
                n += 1
                if progress and n % 5000 == 0:
                    progress(n)
    return private, alloc, partial, ("some files unreadable" if partial else "")


def last_used(path: str, depth: int = 2, budget: int = 3000) -> Optional[float]:
    """Newest file atime/mtime near the top of `path` (dir atimes are useless: scans bump them)."""
    best = None
    try:
        st = os.lstat(path)
        best = st.st_mtime
        if not os.path.isdir(path):
            return max(st.st_atime, st.st_mtime)
    except OSError:
        return None
    frontier = [path]
    seen = 0
    for _ in range(depth + 1):
        nxt = []
        for d in frontier:
            try:
                with os.scandir(d) as it:
                    for e in it:
                        seen += 1
                        if seen > budget:
                            return best
                        try:
                            st = e.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if e.is_dir(follow_symlinks=False):
                            t = st.st_mtime
                            nxt.append(e.path)
                        else:
                            t = max(st.st_atime, st.st_mtime)
                        if best is None or t > best:
                            best = t
            except OSError:
                continue
        frontier = nxt
    return best


def days_ago(t: Optional[float]) -> Optional[int]:
    return None if t is None else max(0, int((NOW - t) // DAY))


# --------------------------------------------------------------------------- collectors
# Each collector lists candidate items cheaply (no sizing). Sizing happens later, in parallel.

def mk(path, cat, verdict, reason, **kw) -> Item:
    return Item(path=path, category=cat, verdict=verdict, reason=reason, **kw)


def hf_home() -> str:
    return os.environ.get("HF_HOME", H(".cache", "huggingface"))


def hf_hub() -> str:
    return os.environ.get("HF_HUB_CACHE", os.path.join(hf_home(), "hub"))


def models_dir() -> str:
    return os.environ.get("DISK_CLEANER_MODELS_DIR", H("models"))


def local_model_names() -> Dict[str, str]:
    """lowercased folder name -> path, for ~/models and one level of grouping folders."""
    out = {}
    for p in listdir(models_dir()):
        if isdir(p):
            out[os.path.basename(p).lower()] = p
    return out


def hub_repos() -> List[Tuple[str, str, str]]:
    """(path, repo_type, repo_id) for every repo folder in the HF hub cache."""
    out = []
    for p in listdir(hf_hub()):
        name = os.path.basename(p)
        m = re.match(r"(models|datasets|spaces)--(.+)", name)
        if m and isdir(p):
            out.append((p, m.group(1)[:-1], m.group(2).replace("--", "/")))
    return out


def collect_hf() -> List[Item]:
    items = []
    home, hub = hf_home(), hf_hub()
    if not isdir(home):
        return items
    local = local_model_names()
    hf_cmd = "hf" if have("hf") else None
    for path, rtype, repo in hub_repos():
        base = repo.split("/")[-1].lower()
        dup = local.get(base)
        cmd = [hf_cmd, "cache", "rm", f"{rtype}/{repo}", "--yes"] if hf_cmd else None
        if dup:
            items.append(mk(path, "hf", SAFE, f"duplicate: same model is in {tildify(dup)}",
                            kind=f"HF {rtype} (dup)", clean_cmd=cmd))
        elif rtype == "model":
            items.append(mk(path, "hf", REGEN, f"re-downloadable: hf download {repo}",
                            kind="HF model", clean_cmd=cmd))
        else:
            items.append(mk(path, "hf", REGEN, f"re-downloadable {rtype}: {repo}",
                            kind=f"HF {rtype}", clean_cmd=cmd))
    known = {"hub": None,
             "datasets": (REGEN, "processed datasets (Arrow); load_dataset() rebuilds them"),
             "xet": (SAFE, "Xet chunk cache for downloads"),
             "assets": (REGEN, "library-managed assets cache"),
             "modules": (REGEN, "dynamic code for datasets/evaluate; re-fetched on use"),
             "accelerate": (CHECK, "accelerate config - tiny, keep unless you know"),
             }
    for p in listdir(home):
        n = os.path.basename(p)
        if n in PROTECTED_NAMES or n.startswith(".") and n != ".locks":
            continue
        if n in known:
            if known[n] is None:
                continue
            v, r = known[n]
            items.append(mk(p, "hf", v, r, kind="HF cache"))
        elif isdir(p):
            items.append(mk(p, "hf", CHECK, "unrecognised folder in the HF home", kind="HF cache",
                            can_clean=False, hint=f"inspect {tildify(p)}"))
    # dataset sub-breakdown
    ds = os.path.join(home, "datasets")
    if isdir(ds):
        items = [i for i in items if i.path != ds]
        for p in listdir(ds):
            if isdir(p) and not os.path.basename(p).startswith("_"):
                items.append(mk(p, "hf", REGEN, "processed dataset cache; rebuilt by load_dataset()",
                                kind="HF dataset"))
    lk = os.path.join(hub, ".locks")
    if isdir(lk):
        items.append(mk(lk, "hf", SAFE, "stale download lock files", kind="HF cache"))
    return items


def collect_models() -> List[Item]:
    items = []
    hub_names = {r.split("/")[-1].lower(): r for _, _, r in hub_repos()}
    for p in listdir(models_dir()):
        if not isdir(p):
            continue
        n = os.path.basename(p)
        it = mk(p, "models", KEEP, "", kind="local model")
        it.last_used = last_used(p, depth=3)
        d = days_ago(it.last_used)
        if n.lower() in hub_names:
            it.reason = f"keep this one; the HF cache copy ({hub_names[n.lower()]}) is the duplicate"
        elif d is not None and d > 60:
            it.verdict = CHECK
            it.reason = f"not touched in {d} days; delete if you no longer run it"
        else:
            it.reason = "your local model, used recently"
        items.append(it)
    return items


def simctl_devices() -> Dict[str, dict]:
    rc, out, _ = run(["xcrun", "simctl", "list", "devices", "-j"], timeout=60)
    devs = {}
    if rc == 0:
        try:
            for runtime, lst in json.loads(out).get("devices", {}).items():
                rt = runtime.split(".")[-1].replace("-", " ", 1).replace("-", ".")
                for d in lst:
                    d["runtime"] = rt
                    devs[d["udid"]] = d
        except (ValueError, KeyError):
            pass
    return devs


def simctl_runtimes() -> List[dict]:
    rc, out, _ = run(["xcrun", "simctl", "runtime", "list", "-j"], timeout=60)
    if rc != 0:
        return []
    try:
        return list(json.loads(out).values())
    except ValueError:
        return []


def _ver_key(v: str) -> Tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def collect_xcode() -> List[Item]:
    items = []
    dev = H("Library", "Developer")
    if not isdir(dev):
        return items
    xcrun = have("xcrun")

    # Simulator devices: one row each, clone-aware sizes.
    devdir = os.path.join(dev, "CoreSimulator", "Devices")
    devs = simctl_devices() if xcrun else {}
    for p in listdir(devdir):
        udid = os.path.basename(p)
        if not isdir(p):
            continue
        d = devs.get(udid)
        if d is None:
            it = mk(p, "xcode", CHECK, "device folder simctl doesn't know about (orphan?)",
                    kind="simulator")
        elif not d.get("isAvailable", True):
            it = mk(p, "xcode", SAFE, f"{d['name']} ({d['runtime']}): unavailable, its runtime is gone",
                    kind="simulator", clean_cmd=["xcrun", "simctl", "delete", udid])
        else:
            state = d.get("state", "")
            it = mk(p, "xcode", REGEN,
                    f"{d['name']} ({d['runtime']}{', BOOTED' if state == 'Booted' else ''}): "
                    "Xcode recreates it; installed apps/data lost",
                    kind="simulator", clean_cmd=["xcrun", "simctl", "delete", udid])
        it.measure = "clone"
        items.append(it)

    # Simulator runtimes (disk images under /System/Library/AssetsV2 or /Library/Developer).
    rts = simctl_runtimes() if xcrun else []
    newest: Dict[str, str] = {}
    for r in rts:
        plat = r.get("platformIdentifier", "")
        if r.get("state") == "Ready" and _ver_key(r.get("version", "0")) > _ver_key(newest.get(plat, "0")):
            newest[plat] = r.get("version", "0")
    used_runtimes = {d.get("runtime", "") for d in devs.values()}
    for r in rts:
        rid = r.get("identifier", "")
        name = os.path.basename(r.get("runtimeBundlePath", "")).replace(".simruntime", "") \
            or r.get("runtimeIdentifier", rid)
        path = r.get("path") or r.get("mountPath") or rid
        lu = r.get("lastUsedAt")
        t = None
        if lu:
            try:
                t = time.mktime(time.strptime(lu[:19], "%Y-%m-%dT%H:%M:%S")) - time.timezone
            except ValueError:
                pass
        state = r.get("state", "?")
        cmd = ["xcrun", "simctl", "runtime", "delete", rid] if r.get("deletable", True) else None
        plat = r.get("platformIdentifier", "")
        if state != "Ready" or r.get("unusableErrorMessage"):
            v, why = SAFE, f"{name}: unusable runtime (state {state})"
        elif newest.get(plat) and _ver_key(r.get("version", "0")) < _ver_key(newest[plat]):
            v, why = CHECK, f"{name}: older than {newest[plat]}; delete unless you test on it"
        elif days_ago(t) is not None and days_ago(t) > 60:
            v, why = CHECK, f"{name}: not used in {days_ago(t)} days"
        else:
            v, why = KEEP, f"{name}: current runtime"
        it = mk(path, "xcode", v, why + " (counted as System Data)", kind="sim runtime", label=f"[sim runtime] {name} ({tildify(path)[:48]}…)",
                size=r.get("sizeBytes"), measure="given", last_used=t, clean_cmd=cmd,
                can_clean=cmd is not None, hint="" if cmd else "not deletable by simctl")
        items.append(it)

    def per_child(parent, verdict, reason_fn, kind, old_days=None):
        for p in listdir(parent):
            if isdir(p):
                it = mk(p, "xcode", verdict, reason_fn(os.path.basename(p)), kind=kind)
                if old_days is not None:
                    it.last_used = last_used(p, depth=1)
                    d = days_ago(it.last_used)
                    if d is not None and d > old_days:
                        it.verdict = SAFE
                        it.reason += f"; untouched {d} days"
                items.append(it)

    per_child(os.path.join(dev, "Xcode", "DerivedData"), SAFE,
              lambda n: f"build products for {n.rsplit('-', 1)[0]}; rebuilt on next build",
              "DerivedData")
    for plat in ("iOS", "watchOS", "tvOS", "visionOS", "macOS"):
        per_child(os.path.join(dev, "Xcode", f"{plat} DeviceSupport"), REGEN,
                  lambda n, plat=plat: f"{plat} {n.split(' ')[0]} device symbols; re-copied (slowly) "
                                       "when that device next connects",
                  "DeviceSupport", old_days=90)
    simple = [
        (("Xcode", "Archives"), KEEP, "app archives - needed to symbolicate crashes of shipped builds", None),
        (("Xcode", "DeviceLogs"), SAFE, "crash/device logs pulled from devices", None),
        (("Xcode", "Products"), SAFE, "exported build products", None),
        (("Xcode", "UserData", "Previews"), SAFE, "SwiftUI preview simulators/data; rebuilt", None),
        (("Xcode", "UserData", "IB Support"), SAFE, "Interface Builder caches", None),
        (("Xcode", "DocumentationCache"), SAFE, "documentation cache", None),
        (("CoreSimulator", "Caches"), SAFE, "simulator dyld/shared caches; rebuilt on boot", None),
        (("CoreSimulator", "Temp"), SAFE, "simulator temp files", None),
        (("DVTDownloads",), SAFE, "Xcode download staging (finished downloads)", None),
        (("XCPGDevices",), SAFE, "Playground simulators", "clone"),
        (("XCTestDevices",), SAFE, "simulator clones made by parallel UI tests", "clone"),
    ]
    for parts, v, why, meas in simple:
        p = os.path.join(dev, *parts)
        if isdir(p):
            it = mk(p, "xcode", v, why, kind="Xcode")
            if meas:
                it.measure = meas
            items.append(it)
    # ~/Library/Developer/CoreDevice/DeviceFS is a virtual devicefs mount (0 bytes on disk) that
    # shows booted simulators/devices; the real data lives in the CoreDeviceService container.
    cds = H("Library", "Containers", "com.apple.CoreDevice.CoreDeviceService")
    if isdir(cds):
        items.append(mk(cds, "xcode", CHECK,
                        "CoreDevice service data (backs ~/Library/Developer/CoreDevice/DeviceFS, a virtual "
                        "mount that itself uses no disk); quit Xcode and look inside before deleting",
                        kind="CoreDevice", can_clean=False, hint="inspect; Xcode recreates it"))
    xc = H("Library", "Caches", "com.apple.dt.Xcode")
    if isdir(xc):
        items.append(mk(xc, "xcode", SAFE, "Xcode's own cache", kind="Xcode"))
    return items


# path, verdict, reason, clean command (None = remove folder), kind, flags
TOOL_CACHES = [
    ((".cache", "uv"), SAFE, "uv package cache; venvs keep working (may free less: uv clones files into venvs)",
     ["uv", "cache", "clean"], "uv"),
    (("Library", "Caches", "pip"), SAFE, "pip wheel/http cache", [sys.executable, "-m", "pip", "cache", "purge"], "pip"),
    ((".cache", "pip"), SAFE, "pip cache (XDG location)", None, "pip"),
    ((".npm", "_cacache"), SAFE, "npm package cache", ["npm", "cache", "clean", "--force"], "npm"),
    ((".npm", "_npx"), SAFE, "npx one-off package installs", None, "npm"),
    ((".npm", "_logs"), SAFE, "npm logs", None, "npm"),
    (("Library", "Caches", "Yarn"), SAFE, "yarn cache", ["yarn", "cache", "clean"], "yarn"),
    (("Library", "pnpm", "store"), SAFE, "pnpm content store (unreferenced parts)", ["pnpm", "store", "prune"], "pnpm"),
    (("Library", "Caches", "pnpm"), SAFE, "pnpm metadata cache", None, "pnpm"),
    ((".bun", "install", "cache"), SAFE, "bun install cache", None, "bun"),
    ((".gradle", "caches"), REGEN, "Gradle dependency/build cache; next build re-downloads", None, "gradle"),
    ((".gradle", "wrapper", "dists"), REGEN, "downloaded Gradle distributions", None, "gradle"),
    ((".gradle", "daemon"), SAFE, "Gradle daemon logs", None, "gradle"),
    ((".m2", "repository"), REGEN, "Maven local repository", None, "maven"),
    (("Library", "Caches", "Homebrew"), SAFE, "downloaded bottles/tarballs", ["brew", "cleanup", "--prune=all", "-s"], "brew"),
    ((".cache", "torch"), REGEN, "torch.hub / torchvision checkpoints; re-downloaded on use", None, "torch"),
    ((".cache", "vllm"), SAFE, "vLLM compile/kernel cache; rebuilt on next start", None, "vllm"),
    ((".cache", "triton"), SAFE, "Triton kernel cache", None, "triton"),
    ((".cache", "whisper"), REGEN, "Whisper model downloads", None, "whisper"),
    ((".cache", "lm-studio"), CHECK, "LM Studio data/models", None, "lmstudio"),
    ((".cache", "puppeteer"), REGEN, "Puppeteer browser downloads", None, "puppeteer"),
    ((".cache", "chrome-devtools-mcp"), SAFE, "chrome-devtools-mcp browser cache", None, "mcp"),
    ((".cache", "codex-runtimes"), REGEN, "Codex CLI runtime downloads", None, "codex"),
    (("Library", "Caches", "ms-playwright"), REGEN, "Playwright browsers; `npx playwright install` restores", None, "playwright"),
    (("Library", "Caches", "CocoaPods"), SAFE, "CocoaPods download cache", ["pod", "cache", "clean", "--all"], "cocoapods"),
    ((".cocoapods", "repos"), REGEN, "CocoaPods spec repos", None, "cocoapods"),
    (("Library", "Caches", "org.swift.swiftpm"), SAFE, "SwiftPM package cache", None, "swiftpm"),
    (("Library", "org.swift.swiftpm"), SAFE, "SwiftPM shared cache", None, "swiftpm"),
    ((".swiftpm",), REGEN, "SwiftPM state/caches", None, "swiftpm"),
    ((".cargo", "registry"), REGEN, "Cargo crate cache", None, "cargo"),
    (("go", "pkg", "mod"), REGEN, "Go module cache", ["go", "clean", "-modcache"], "go"),
    (("Library", "Caches", "go-build"), SAFE, "Go build cache", ["go", "clean", "-cache"], "go"),
    (("Library", "Caches", "JetBrains"), SAFE, "JetBrains IDE caches (quit the IDE first)", None, "jetbrains"),
    (("Library", "Caches", "Google"), SAFE, "Chrome/Google caches (quit Chrome first)", None, "browser"),
    (("Library", "Caches", "claude-cli-nodejs"), SAFE, "Claude Code CLI cache", None, "claude"),
    ((".expo",), REGEN, "Expo CLI caches", None, "expo"),
    ((".android", "avd"), CHECK, "Android emulator images - your AVDs", None, "android"),
    (("Library", "Android", "sdk"), CHECK, "Android SDK; re-installable via Android Studio", None, "android"),
    ((".gem",), CHECK, "Ruby gems installed for your user", None, "ruby"),
    (("Library", "Logs"), SAFE, "user log files", None, "logs"),
]


def collect_caches() -> List[Item]:
    items = []
    claimed = set()
    for parts, v, why, cmd, kind in TOOL_CACHES:
        p = H(*parts)
        claimed.add(p)
        if not isdir(p):
            continue
        it = mk(p, "caches", v, why, kind=kind)
        if cmd and have(cmd[0]):
            it.clean_cmd = cmd
        if v == CHECK:
            it.can_clean = False
            it.hint = f"review {it.short} yourself"
        if kind == "uv":
            it.upper_bound = True
        items.append(it)
    # Everything else in ~/Library/Caches, one row per app.
    lc = H("Library", "Caches")
    skip = claimed | {H("Library", "Caches", "com.apple.dt.Xcode")}
    for p in listdir(lc):
        if p in skip or not isdir(p):
            continue
        n = os.path.basename(p)
        if n.startswith("com.apple."):
            it = mk(p, "caches", SAFE, "macOS app cache; regenerated (some are SIP-protected)", kind="app cache")
        else:
            it = mk(p, "caches", SAFE, "app cache; regenerated on demand (quit the app first)", kind="app cache")
        items.append(it)
    return items


def collect_vm() -> List[Item]:
    items = []
    spec = [
        ((".colima",), "colima", "Colima VM disks (all Docker images/containers inside)",
         ["colima", "delete", "--force"], "or prune inside: docker system prune -a"),
        ((".lima",), "lima", "Lima VMs and their disks", None, "limactl list / limactl delete <name>"),
        ((".ollama", "models"), "ollama", "Ollama models", None, "ollama list / ollama rm <name>"),
        ((".omlx", "models"), "omlx", "oMLX models - may duplicate ~/models", None, "inspect, then delete inside oMLX"),
        ((".omlx", "cache"), "omlx", "oMLX cache", None, ""),
        ((".lmstudio", "models"), "lmstudio", "LM Studio models", None, "delete from LM Studio's My Models"),
        (("Library", "Containers", "com.docker.docker"), "docker", "Docker Desktop VM disk",
         None, "docker system prune -a (or Docker Desktop > Troubleshoot > Clean/Purge)"),
        (("Library", "Application Support", "Docker Desktop"), "docker", "Docker Desktop data", None, ""),
        (("Library", "Containers", "com.utmapp.UTM"), "utm", "UTM virtual machines", None, "delete VMs in UTM"),
        (("Parallels",), "parallels", "Parallels VMs", None, "delete VMs in Parallels"),
    ]
    for parts, kind, why, cmd, hint in spec:
        p = H(*parts)
        if not isdir(p):
            continue
        it = mk(p, "vm", CHECK, why, kind=kind, hint=hint)
        if kind == "omlx" and parts[-1] == "cache":
            it.verdict, it.reason = SAFE, "oMLX runtime cache"
        elif cmd and have(cmd[0]):
            it.clean_cmd = cmd
        else:
            it.can_clean = False
        if kind in ("colima", "lima", "docker", "utm", "parallels"):
            it.reason += " (sparse disk: size is what's allocated)"
        if kind in ("ollama", "omlx") and it.verdict == CHECK:
            it.last_used = last_used(p, depth=3)
        items.append(it)
    return items


def collect_system() -> List[Item]:
    items = []
    # APFS local snapshots
    rc, out, err = run(["tmutil", "listlocalsnapshots", "/"], timeout=30)
    for line in out.splitlines():
        line = line.strip()
        m = re.search(r"(\d{4}-\d{2}-\d{2}-\d{6})", line)
        if not m or line.startswith("Snapshots for"):
            continue
        items.append(mk(line, "system", SAFE,
                        "APFS local snapshot - pins blocks of files you already deleted; "
                        "macOS also purges these under pressure",
                        kind="snapshot", measure="none",
                        clean_cmd=["tmutil", "deletelocalsnapshots", m.group(1)]))
    # Trash
    tr = H(".Trash")
    it = mk(tr, "system", SAFE, "files in the Trash", kind="trash",
            clean_cmd=["osascript", "-e", 'tell application "Finder" to empty trash'])
    try:
        os.listdir(tr)
    except PermissionError:
        it.measure = "none"
        it.error = "Operation not permitted"
        it.reason = ("Trash not readable without Full Disk Access (System Settings > Privacy & Security > "
                     "Full Disk Access > add your terminal); check Finder's Trash instead")
    except FileNotFoundError:
        it = None
    if it:
        items.append(it)
    # iOS device backups
    bk = H("Library", "Application Support", "MobileSync", "Backup")
    if isdir(bk) or os.path.exists(bk):
        items.append(mk(bk, "system", CHECK, "iPhone/iPad backups - delete old ones in Finder > device > Manage Backups",
                        kind="backup", can_clean=False, hint="Finder > your device > Manage Backups"))
    # per-user temp (TMPDIR)
    tmp = os.environ.get("TMPDIR", "")
    if tmp and isdir(tmp):
        items.append(mk(os.path.realpath(tmp).rstrip("/"), "system", CHECK,
                        "per-user temp folder; cleared on reboot - don't delete while apps run",
                        kind="temp", can_clean=False, hint="reboot to clear"))
    return items


def collect_other(known: List[str], top: int) -> List[Item]:
    """Biggest hidden dirs in ~ (and ~/.cache/*, ~/Library/{Application Support,Containers,
    Group Containers}/*) that no other category covers."""
    known_set = set(known)

    def covered(p: str) -> bool:
        for k in known_set:
            if p == k or k.startswith(p + "/") or p.startswith(k + "/"):
                return True
        return False

    cands = []
    for p in listdir(HOME):
        if os.path.basename(p).startswith(".") and isdir(p) and p != H(".Trash"):
            cands.append(p)
    for parent in (H(".cache"), H("Library", "Application Support"),
                   H("Library", "Containers"), H("Library", "Group Containers")):
        cands.extend(p for p in listdir(parent) if isdir(p))
    out = []
    for p in cands:
        if covered(p):
            # an ancestor of known paths (e.g. ~/.cache) - its children were added separately
            continue
        out.append(mk(p, "other", CHECK, "not in the known list - look inside before deleting",
                      kind="unknown", can_clean=False, hint=f"open {tildify(p)}"))
    return out  # trimmed to --top after sizing


# --------------------------------------------------------------------------- worktrees
# Claude Code creates a git worktree per parallel session under <repo>/.claude/worktrees/<name>.
# They are never removed automatically and each carries its own node_modules, build output and
# ignored files, so they pile up. A worktree is offered for removal only when git says it has
# nothing uncommitted and nothing unpushed; its branch is always kept.

WORKTREE_DIR = os.path.join(".claude", "worktrees")
# Ignored folders that rebuild on their own; anything else ignored is reported as data you'd lose.
REGEN_IGNORED = {"node_modules", ".build", "build", "dist", "out", ".next", ".turbo", ".cache",
                 ".vitest-cache", ".venv", "venv", "__pycache__", ".pytest_cache", ".mypy_cache",
                 ".ruff_cache", "DerivedData", "Pods", ".gradle", "target", ".expo", ".parcel-cache",
                 "coverage", ".svelte-kit", ".nuxt", ".swiftpm", ".dart_tool"}
SKIP_WALK = {"Library", "node_modules", "models", "Applications", "Pictures", "Music", "Movies"}
RECENT_SECONDS = DAY


def worktree_roots() -> List[str]:
    env = os.environ.get("DISK_CLEANER_WORKTREE_ROOTS")
    if env:
        return [os.path.expanduser(r) for r in env.split(":") if r]
    return [HOME]


def find_worktree_parents(max_depth: int = 4) -> List[str]:
    """Folders named <repo>/.claude/worktrees, searched up to max_depth below each root."""
    found, seen = [], set()

    def walk(d: str, depth: int):
        wt = os.path.join(d, WORKTREE_DIR)
        if isdir(wt) and wt not in seen:
            seen.add(wt)
            found.append(wt)
        if depth >= max_depth:
            return
        try:
            ents = list(os.scandir(d))
        except OSError:
            return
        for e in ents:
            n = e.name
            if n.startswith(".") or n in SKIP_WALK:
                continue
            try:
                if e.is_dir(follow_symlinks=False):
                    walk(e.path, depth + 1)
            except OSError:
                pass

    for r in worktree_roots():
        if isdir(r):
            walk(r, 0)
    return found


def git(wt: str, *args: str, timeout: int = 120) -> Tuple[int, str]:
    rc, out, _ = run(["git", "-C", wt, *args], timeout=timeout)
    return rc, out


def worktree_state(wt: str) -> dict:
    """Everything needed to decide about one worktree. Read-only (no index refresh / lock files)."""
    os.environ["GIT_OPTIONAL_LOCKS"] = "0"
    st: dict = {"ok": False}
    if not os.path.exists(os.path.join(wt, ".git")):
        st["error"] = "not a git worktree (no .git)"
        return st
    rc, common = git(wt, "rev-parse", "--path-format=absolute", "--git-common-dir")
    rc2, gitdir = git(wt, "rev-parse", "--path-format=absolute", "--git-dir")
    if rc or rc2:
        st["error"] = "git can't read it (broken worktree link?)"
        return st
    common, gitdir = common.strip(), gitdir.strip()
    st["main"] = os.path.dirname(common) if os.path.basename(common) == ".git" else common
    st["locked"] = os.path.exists(os.path.join(gitdir, "locked"))
    rc, branch = git(wt, "branch", "--show-current")
    st["branch"] = branch.strip() or "(detached)"
    rc, status = git(wt, "status", "--porcelain", "--untracked-files=normal")
    if rc:
        st["error"] = "git status failed"
        return st
    st["dirty"] = sum(1 for l in status.splitlines() if l.strip())
    rc, remotes = git(wt, "remote")
    if not remotes.strip():
        st["unpushed"] = -1          # no remote at all: nothing is backed up
    else:
        rc, n = git(wt, "rev-list", "--count", "HEAD", "--not", "--remotes")
        st["unpushed"] = int(n.strip()) if rc == 0 and n.strip().isdigit() else -1
    # ignored files that would be lost (regenerable folders like node_modules don't count)
    rc, ign = git(wt, "ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory")
    lost, sample = 0, []
    for rel in [x for x in ign.split("\0") if x]:
        rel = rel.rstrip("/")
        if any(part in REGEN_IGNORED for part in rel.split("/")):
            continue
        p = os.path.join(wt, rel)
        n = (du_size(p)[0] or 0) if isdir(p) else (os.lstat(p).st_size if os.path.lexists(p) else 0)
        lost += n
        if n >= 50 << 20:
            sample.append((n, rel))
    st["ignored_lost"] = lost
    st["ignored_sample"] = [r for _, r in sorted(sample, reverse=True)[:3]]
    # most recent activity: index / HEAD of this worktree
    times = [os.path.getmtime(os.path.join(gitdir, f)) for f in ("index", "HEAD", "logs/HEAD")
             if os.path.exists(os.path.join(gitdir, f))]
    st["active"] = max(times) if times else None
    st["ok"] = True
    return st


def worktree_verdict(st: dict) -> Tuple[str, str, bool, str]:
    """(verdict, reason, can_clean, hint)"""
    if not st.get("ok"):
        return CHECK, st.get("error", "unreadable"), False, "inspect it by hand"
    br = st["branch"]
    if st["locked"]:
        return CHECK, f"locked worktree ({br})", False, "git worktree unlock <path> first"
    if st["dirty"]:
        return CHECK, f"{st['dirty']} uncommitted change(s) on {br}", False, "commit or discard first"
    if st["unpushed"] == -1:
        return CHECK, f"{br}: no remote, commits exist only here", False, "push the branch first"
    if st["unpushed"]:
        return CHECK, f"{st['unpushed']} unpushed commit(s) on {br}", False, "push the branch first"
    if st["active"] and NOW - st["active"] < RECENT_SECONDS:
        return (CHECK, f"{br}: used in the last 24h - a session may still be running", False,
                "wait until that session is done")
    if st["ignored_lost"] >= 50 << 20:
        what = ", ".join(st["ignored_sample"]) or "ignored files"
        return (CHECK, f"{br} is committed+pushed, but {human(st['ignored_lost'])} of git-ignored "
                       f"files would be lost ({what})", True, "")
    return SAFE, f"{br}: nothing uncommitted or unpushed; branch is kept", True, ""


def collect_worktrees(jobs: int = 4) -> List[Item]:
    paths = [p for parent in find_worktree_parents() for p in listdir(parent) if isdir(p)]
    items: List[Item] = []

    def one(p: str) -> Item:
        st = worktree_state(p)
        verdict, reason, can, hint = worktree_verdict(st)
        repo = os.path.basename(st.get("main", "")) or os.path.basename(os.path.dirname(os.path.dirname(os.path.dirname(p))))
        it = mk(p, "worktrees", verdict, reason, kind="worktree", can_clean=can, hint=hint,
                label=f"[worktree] {repo}/{os.path.basename(p)}")
        it.last_used = st.get("active")
        if can and st.get("main"):
            it.clean_cmd = ["git", "-C", st["main"], "worktree", "remove", p]
        return it

    with ThreadPoolExecutor(max_workers=max(1, jobs)) as ex:
        for it in ex.map(one, paths):
            items.append(it)
    return items


def recheck_worktree(path: str) -> Optional[str]:
    """Re-verify right before removal; returns a reason to skip, or None."""
    st = worktree_state(path)
    if not st.get("ok"):
        return st.get("error", "unreadable")
    if st["locked"]:
        return "locked"
    if st["dirty"]:
        return f"now has {st['dirty']} uncommitted change(s)"
    if st["unpushed"]:
        return "now has unpushed commits" if st["unpushed"] > 0 else "no remote"
    if st["active"] and NOW - st["active"] < RECENT_SECONDS and time.time() - st["active"] < RECENT_SECONDS:
        return "used in the last 24h"
    return None


COLLECTORS = {
    "hf": collect_hf, "models": collect_models, "xcode": collect_xcode,
    "caches": collect_caches, "vm": collect_vm, "system": collect_system,
    "worktrees": collect_worktrees,
}

# Extra paths we know about even when their category is not being scanned (for "other").
STATIC_KNOWN = [H(".cache", "huggingface"), H("models"), H("Library", "Developer"), H(".Trash"),
                H(".colima"), H(".lima"), H(".ollama"), H(".omlx"), H(".npm"), H(".gradle"),
                H(".lmstudio"), H("Library", "Caches")] + [H(*t[0]) for t in TOOL_CACHES]


# --------------------------------------------------------------------------- sizing (parallel, with progress)

class Progress:
    def __init__(self, total: int, enabled: bool):
        self.total, self.done, self.enabled = total, 0, enabled
        self.running: Dict[str, float] = {}
        self.extra: Dict[str, str] = {}
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.t0 = time.time()
        self.width = shutil.get_terminal_size((100, 20)).columns
        if enabled:
            threading.Thread(target=self._tick, daemon=True).start()

    def start(self, p):
        with self.lock:
            self.running[p] = time.time()

    def note(self, p, s):
        with self.lock:
            self.extra[p] = s

    def finish(self, it: Item):
        with self.lock:
            self.running.pop(it.path, None)
            self.extra.pop(it.path, None)
            self.done += 1
            if self.enabled and it.size is not None and it.size >= 1 << 30:
                self._line(f"  {human(it.size):>7}  {it.short}", end="\n")

    def _line(self, s, end=""):
        sys.stderr.write("\r\033[K" + s[: self.width - 1] + end)
        sys.stderr.flush()

    def _tick(self):
        while not self.stop.wait(0.3):
            with self.lock:
                if not self.running:
                    continue
                p, t = max(self.running.items(), key=lambda kv: -kv[1])
                oldest = min(self.running.items(), key=lambda kv: kv[1])
                ex = self.extra.get(oldest[0], "")
                self._line(f"[{self.done}/{self.total}] {time.time() - self.t0:4.0f}s  sizing "
                           f"{tildify(oldest[0])} ({time.time() - oldest[1]:.0f}s{', ' + ex if ex else ''})"
                           + (f" +{len(self.running) - 1} more" if len(self.running) > 1 else ""))

    def close(self):
        self.stop.set()
        if self.enabled:
            self._line(f"sized {self.done} items in {time.time() - self.t0:.0f}s", end="\n")


def measure(items: List[Item], jobs: int, clone_all: bool, show_progress: bool) -> None:
    todo = [i for i in items if i.measure in ("du", "clone") and i.size is None]
    prog = Progress(len(todo), show_progress)

    def work(it: Item):
        prog.start(it.path)
        if it.measure == "clone" or (clone_all and it.measure == "du"):
            priv, alloc, partial, err = clone_aware_size(
                it.path, progress=lambda n, p=it.path: prog.note(p, f"{n:,} files"))
            it.size, it.du_size, it.partial, it.error = priv, alloc, partial, err
            it.measure = "clone"
        else:
            it.size, it.partial, it.error = du_size(it.path)
        if it.last_used is None and it.measure != "none":
            it.last_used = last_used(it.path)
        return it

    try:
        with ThreadPoolExecutor(max_workers=max(1, jobs)) as ex:
            futs = [ex.submit(work, it) for it in todo]
            for f in as_completed(futs):
                prog.finish(f.result())
    finally:
        prog.close()


# --------------------------------------------------------------------------- report

C = {"safe": "\033[32m", "regen": "\033[33m", "check": "\033[35m", "keep": "\033[36m",
     "dim": "\033[2m", "bold": "\033[1m", "reset": "\033[0m"}


def fmt_size(it: Item) -> str:
    s = human(it.size)
    if it.measure == "clone":
        s = "~" + s
    elif it.upper_bound:
        s = "<=" + s
    if it.partial:
        s = ">=" + s
    return s


def fmt_date(t: Optional[float]) -> str:
    if t is None:
        return "-"
    return time.strftime("%Y-%m-%d", time.localtime(t))


def print_report(items: List[Item], min_size: int, color: bool, cats: List[str]) -> None:
    def col(k, s):
        return f"{C[k]}{s}{C['reset']}" if color else s

    w = shutil.get_terminal_size((160, 20)).columns
    shown, hidden, unreadable = [], [], []
    for it in items:
        # rows of unknown size (snapshots, unreadable Trash) are always shown
        if it.size is None and it.measure != "none":
            unreadable.append(it)      # du could not read the folder at all (TCC-protected)
        elif it.size is None or it.size >= min_size:
            shown.append(it)
        else:
            hidden.append(it)
    shown.sort(key=lambda i: (i.size is None, -(i.size or 0)))

    print()
    print(col("bold", f"{'SIZE':>9}  {'LAST USED':<10}  {'CATEGORY':<7}  {'VERDICT':<17}  PATH  -  reason"))
    for it in shown:
        line_head = (f"{fmt_size(it):>9}  {fmt_date(it.last_used):<10}  {it.category:<7}  ")
        verdict = f"{VERDICT_LABEL[it.verdict]:<17}"
        tail = f"  {it.short}  -  {it.reason}"
        if it.measure == "clone" and it.du_size:
            tail += f" [du would say {human(it.du_size)}]"
        if it.error and it.measure == "none":
            tail += f" [{it.error}]"
        room = w - len(line_head) - len(verdict) - 1
        if sys.stdout.isatty() and len(tail) > room > 20:
            tail = tail[: room - 1] + "…"
        print(line_head + col(it.verdict, verdict) + tail)
    if hidden:
        by_cat: Dict[str, List[Item]] = {}
        for it in hidden:
            by_cat.setdefault(it.category, []).append(it)
        print(col("dim", "  + below --min-size " + human(min_size) + ": " + ", ".join(
            f"{c} {len(v)} items {human(sum(i.size or 0 for i in v))}" for c, v in sorted(by_cat.items()))))

    if unreadable:
        print(col("dim", f"  + {len(unreadable)} folders not readable (macOS privacy protection): "
                  + ", ".join(i.short for i in unreadable[:6]) + (" …" if len(unreadable) > 6 else "")
                  + " - grant Full Disk Access to your terminal to size them"))

    # Totals
    tot = {v: 0 for v in VERDICT_ORDER}
    for it in items:
        if it.size:
            tot[it.verdict] += it.size
    print()
    print(col("bold", "Totals (all rows, including small ones):"))
    def row(k, label, n, extra=""):
        print("  " + col(k, f"{label:<28}") + f"{human(n):>8}{extra}")
    row(SAFE, "safe to delete", tot[SAFE])
    row(REGEN, "regenerable, slow", tot[REGEN])
    row("bold", "reclaimable (safe + regen)", tot[SAFE] + tot[REGEN])
    row(CHECK, "check manually", tot[CHECK], "   (your call; not counted above)")
    row(KEEP, "keep", tot[KEEP])
    notes = []
    if any(i.measure == "clone" for i in items):
        notes.append("~ = clone-aware (APFS private bytes = what deleting actually frees; "
                     "plain du over-counts simulator clones that share blocks with runtimes)")
    if any(i.upper_bound for i in items):
        notes.append("<= = upper bound; files may be APFS clones shared elsewhere (try --clone-aware)")
    if any(i.partial for i in items):
        notes.append(">= = some files unreadable; give your terminal Full Disk Access for exact numbers")
    if any(i.kind == "snapshot" for i in items):
        notes.append("? snapshots: APFS doesn't report per-snapshot size; deleting them frees space "
                     "held by files you already deleted")
    notes.append("LAST USED = newest file access/modify time near the top of the folder (approximate)")
    for n in notes:
        print(col("dim", "  " + n))


# --------------------------------------------------------------------------- clean

def safe_to_rm(path: str) -> Optional[str]:
    """Return a refusal reason, or None if removing `path` is allowed."""
    rp = os.path.realpath(path)
    if not rp.startswith(HOME + "/"):
        return "outside your home folder"
    if os.path.basename(rp) in PROTECTED_NAMES:
        return "protected (auth token)"
    forbidden = {HOME, H("Library"), H("Library", "Caches"), H(".cache"), os.path.realpath(hf_home()),
                 os.path.realpath(hf_hub()), os.path.realpath(models_dir()), H("Library", "Developer"),
                 H("Documents"), H("Desktop"), H("Downloads")}
    if rp in forbidden:
        return "refusing to remove a top-level folder"
    for n in PROTECTED_NAMES:
        if os.path.exists(os.path.join(rp, n)):
            return f"contains {n}"
    return None


def describe_action(it: Item) -> str:
    if it.clean_cmd:
        return "run: " + " ".join(f"'{a}'" if " " in a else a for a in it.clean_cmd)
    return f"delete folder: {it.path}"


def free_bytes() -> int:
    return shutil.disk_usage("/System/Volumes/Data" if os.path.isdir("/System/Volumes/Data") else "/").free


def do_clean(items: List[Item], verdicts: List[str], min_size: int, color: bool) -> None:
    cands = [i for i in items if i.verdict in verdicts and i.can_clean and
             (i.size is None or i.size >= min_size)]
    cands.sort(key=lambda i: -(i.size or 0))
    if not cands:
        print("\nNothing to clean with the current filters.")
        return
    print(f"\n--clean: {len(cands)} candidates. For each: y = do it, n = skip (default), "
          "a = this and every remaining item with the same category and verdict, q = stop.\n")
    start_free = free_bytes()
    bulk: set = set()
    for idx, it in enumerate(cands):
        print(f"{fmt_size(it):>9}  [{VERDICT_LABEL[it.verdict]}]  {it.short}")
        print(f"           {it.reason}")
        if not it.clean_cmd:
            why = safe_to_rm(it.path)
            if why:
                print(f"           skipped: {why}\n")
                continue
        print(f"           will {describe_action(it)}")
        if (it.category, it.verdict) in bulk:
            ans = "y"
        else:
            try:
                ans = input("           proceed? [y/N/a/q] ").strip().lower()
            except EOFError:
                ans = "q"
            if ans == "a":
                rest = [c for c in cands[idx:] if (c.category, c.verdict) == (it.category, it.verdict)]
                tot = sum(c.size or 0 for c in rest)
                try:
                    ok_all = input(f"           delete all {len(rest)} remaining '{it.category}' items marked "
                                   f"'{VERDICT_LABEL[it.verdict]}' "
                                   f"({human(tot)})? [y/N] ").strip().lower() == "y"
                except EOFError:
                    ok_all = False
                if ok_all:
                    bulk.add((it.category, it.verdict))
                    ans = "y"
                else:
                    ans = "n"
        if ans == "q":
            break
        if ans != "y":
            print()
            continue
        if it.kind == "worktree":
            why = recheck_worktree(it.path)
            if why:
                print(f"           skipped: {why}\n")
                continue
        before = free_bytes()
        if it.clean_cmd:
            r = subprocess.run(it.clean_cmd)
            ok = r.returncode == 0
            if not ok:
                print(f"           command exited {r.returncode}")
        else:
            try:
                shutil.rmtree(it.path)
                ok = True
            except OSError as e:
                ok = False
                print(f"           error: {e}")
        freed = free_bytes() - before
        print(f"           {'done' if ok else 'FAILED'}; free space +{human(max(0, freed))}\n")
    print(f"Total free space change: +{human(max(0, free_bytes() - start_free))} "
          "(APFS may release some space a little later)")


# --------------------------------------------------------------------------- main

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="disk-cleaner",
        description="Size the caches and developer data macOS counts as 'System Data' and say what is "
                    "safe to delete. Report-only unless --clean.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="categories:\n" + "\n".join(f"  {k:<9} {v}" for k, v in CATEGORIES.items()))
    ap.add_argument("categories", nargs="*", metavar="CATEGORY",
                    help="only scan these categories (default: all). e.g. `disk-cleaner xcode hf`")
    ap.add_argument("--min-size", type=parse_size, default=parse_size("100M"),
                    help="hide rows smaller than this (still counted in totals). default 100M")
    ap.add_argument("--top", type=int, default=15, help="rows kept from the generic 'other' pass (default 15)")
    ap.add_argument("-j", "--jobs", type=int, default=4, help="parallel size scans (default 4)")
    ap.add_argument("--clone-aware", action="store_true",
                    help="measure every folder clone-aware (slower; exact space freed). "
                         "Simulator devices are always measured this way.")
    ap.add_argument("--json", action="store_true", help="print JSON instead of the table")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--clean", action="store_true",
                    help="after the report, offer each safe/regenerable item for deletion, one at a time")
    ap.add_argument("--include-check", action="store_true",
                    help="with --clean, also offer 'check manually' items that have a known cleanup command")
    args = ap.parse_args(argv)

    if sys.platform != "darwin":
        print("disk-cleaner is for macOS.", file=sys.stderr)
        return 2
    cats = args.categories or list(CATEGORIES)
    bad = [c for c in cats if c not in CATEGORIES]
    if bad:
        ap.error(f"unknown category {bad[0]!r}; choose from: {', '.join(CATEGORIES)}")

    tty = sys.stderr.isatty() and not args.json
    color = sys.stdout.isatty() and not args.no_color and not args.json
    du = shutil.disk_usage("/System/Volumes/Data" if os.path.isdir("/System/Volumes/Data") else "/")
    if not args.json:
        print(f"Disk: {human(du.free)} free of {human(du.total)}.  Scanning: {', '.join(cats)}",
              file=sys.stderr)

    items: List[Item] = []
    known: List[str] = list(STATIC_KNOWN)
    for c in [c for c in CATEGORIES if c != "other"]:
        if c in cats:
            if tty:
                sys.stderr.write(f"\r\033[Klisting {c}...")
                sys.stderr.flush()
            got = COLLECTORS[c](args.jobs) if c == "worktrees" else COLLECTORS[c]()
            items.extend(got)
            known.extend(i.path for i in got)
    other: List[Item] = []
    if "other" in cats:
        other = collect_other(known, args.top)
        items.extend(other)
    if tty:
        sys.stderr.write("\r\033[K")

    try:
        measure(items, args.jobs, args.clone_aware, tty)
    except KeyboardInterrupt:
        print("\ninterrupted; showing what was sized so far", file=sys.stderr)

    if other:   # keep only the biggest N of the generic pass
        keep = set(id(i) for i in sorted(other, key=lambda i: -(i.size or 0))[: args.top])
        items = [i for i in items if i.category != "other" or id(i) in keep]

    if args.json:
        out = [dict(asdict(i), verdict_label=VERDICT_LABEL[i.verdict], path_short=i.short)
               for i in sorted(items, key=lambda i: -(i.size or 0))]
        json.dump({"free_bytes": du.free, "total_bytes": du.total, "items": out}, sys.stdout, indent=1)
        print()
        return 0

    print_report(items, args.min_size, color, cats)
    if args.clean:
        verdicts = [SAFE, REGEN] + ([CHECK] if args.include_check else [])
        do_clean(items, verdicts, args.min_size, color)
    else:
        print("\nReport only - nothing was deleted. Re-run with --clean to delete items one by one.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        sys.exit(130)
