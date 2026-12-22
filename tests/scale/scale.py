#!/usr/bin/env python3
"""scale: RIB memory and CPU baseline driver for rustybgpd.

Builds a static rustybgpd (optionally with --features shard-lock-stats),
starts it as a route reflector on an isolated podman network with streaming
generators (iBGP non-clients) and fast sinks (iBGP RR clients), runs the
measurement phases and writes a self-contained bundle:

    python3 tests/scale/scale.py build [--features shard-lock-stats] [--from-commit REV]
    python3 tests/scale/scale.py run --prefixes 1000000 [--family vpnv4] [--senders 2]
    python3 tests/scale/scale.py selftest
    python3 tests/scale/scale.py down [--run-id ID ... | --all]
    python3 tests/scale/scale.py aggregate BUNDLE [BUNDLE ...] [--json]

Phases: P0 idle, P1 load, P2 settle, P3 a new sink joins (initial dump),
P4 ROUTE-REFRESH, P5 GetTable (and ListPath), P6 withdraw (or close),
P7 settle. Each phase boundary snapshots the DUT's /proc/1 and its cgroup
files (process RSS and CPU, not `podman stats`).

Safety on a shared podman VM:
  * every container has a --memory limit, and `run` refuses to start unless
    the sum of the limits plus 1 GiB fits in the VM's MemAvailable;
  * `run` refuses while any container it did not create is running, except
    names matching an explicit --allow-running GLOB;
  * only containers and networks carrying this run's label are ever removed
    (`down` needs --run-id or an explicit --all); other containers are
    counted (with their total usage) for the record, nothing else, and
    named only with `run --record-host-names`;
  * the network is --internal, nothing is published, and every container
    runs with no-new-privileges, a pids limit and dropped capabilities.

Python standard library only; podman is the container runtime (SCALE_CTR
overrides the binary name).
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import fnmatch
import hashlib
import io
import json
import math
import os
import platform
import re
import shlex
import shutil
import signal
import statistics
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import tomllib
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
CTR = os.environ.get("SCALE_CTR", "podman")
PREFIX = "rustybgp-scale"
LABEL = "io.rustybgp.scale.run"
NET = f"{PREFIX}-net"
SCHEMA = "rustybgp-scale/v1"
# Run ids as Run and cmd_build make them; `down --run-id` accepts nothing else.
RUN_ID_RE = re.compile(r"(build-)?\d{8}T\d{6}Z-\d+")
# Seconds between the `podman exec` starts of generators and sinks. On a
# podman machine each exec is an ssh connection, and the VM's sshd drops
# handshakes when too many start at once (MaxStartups, 10:30 by default).
EXEC_STAGGER_S = 0.25
# ListPath (`gobgp global rib -j`): the GoBGP CLI needed more than 2.4 KB
# per path in the ctl container (a 2.25 GiB limit was OOM-killed at 1M), so
# `--listpath auto` runs it only up to this many paths.
LISTPATH_B_PER_PATH = 3000
LISTPATH_AUTO_MAX_PATHS = 500_000

# RFC 1918 space outside 10/8, which the prefix layouts use.
SUBNET, GATEWAY = "172.31.97.0/24", "172.31.97.254"
NET_PREFIX = "172.31.97."
DUT_IP, CTL_IP = NET_PREFIX + "10", NET_PREFIX + "5"
GEN_BASE, MAX_GENS = 100, 32
SINK_BASE, MAX_SINKS = 200, 15  # plus one joiner at SINK_BASE + sinks
ASN = 65000  # private (RFC 6996)
LP_BASE = 100

KIB, MIB, GIB = 1 << 10, 1 << 20, 1 << 30
USER_HZ = 100  # /proc/<pid>/stat clock ticks (USER_HZ is 100 on Linux)

BUILDER_IMAGES = {
    "aarch64-unknown-linux-musl":
        "ghcr.io/rust-cross/rust-musl-cross:aarch64-unknown-linux-musl"
        "@sha256:02e790506c5f15a533bc05b3af8719b16a8a2314480f6f0fdc0166432035d9b4",
}

SNAP_FILES = ["/proc/uptime", "/proc/loadavg", "/proc/1/stat", "/proc/1/status", "/proc/1/smaps_rollup",
              "/sys/fs/cgroup/memory.current", "/sys/fs/cgroup/memory.peak", "/sys/fs/cgroup/memory.max",
              "/sys/fs/cgroup/memory.events", "/sys/fs/cgroup/memory.stat", "/sys/fs/cgroup/cpu.stat"]
SNAP_SH = 'for f in "$@"; do echo "==> $f"; cat "$f" 2>&1; done'
# Waits until rustybgpd (PID 1) used at most 5 ticks in one second, then
# prints /proc/uptime: the DUT has finished the work of the phase.
QUIESCE_SH = ("t() { awk '{print $14+$15}' /proc/1/stat; }; p=$(t); "
              "while :; do sleep 1; c=$(t); if [ $((c-p)) -le 5 ]; then cat /proc/uptime; exit 0; fi; p=$c; done")


class Refuse(Exception):
    """Preflight refused to start; nothing was created.

    `stored` is the text written to the bundle (`refused.json`): the same
    reason without the names of other workloads on the host (SEC-005).
    """

    def __init__(self, msg: str, stored: str | None = None):
        super().__init__(msg)
        self.stored = msg if stored is None else stored


def log(*a) -> None:
    print("[scale]", *a, file=sys.stderr, flush=True)


SSH_FAILURES = ("handshake failed", "connection reset by peer", "kex_exchange_identification",
                "connection closed by remote host")


def ssh_hint(text: str | None) -> str:
    """An explanation, when `text` shows that podman's ssh connection to its machine failed."""
    t = (text or "").lower()
    if "ssh" not in t or not any(f in t for f in SSH_FAILURES):
        return ""
    return (" [the ssh connection to the podman machine failed before the command ran. The VM's sshd "
            "drops handshakes when too many connections start at once (MaxStartups, 10:30 by default). "
            f"This tool starts its execs {EXEC_STAGGER_S} s apart, so other podman commands (another "
            "session?) were starting at the same time. Retry when the VM is quieter]")


def sh(args: list[str], check: bool = True, timeout: float | None = 600, input_: str | None = None,
       capture: bool = True) -> subprocess.CompletedProcess:
    p = subprocess.run(args, capture_output=capture, text=True, timeout=timeout, input=input_)
    if check and p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {' '.join(args)[:300]}\n"
                           f"{(p.stdout or '')[-2000:]}\n{(p.stderr or '')[-2000:]}{ssh_hint(p.stderr)}")
    return p


def ctr(*args: str, **kw) -> subprocess.CompletedProcess:
    return sh([CTR, *args], **kw)


def jload(text: str | None):
    try:
        return json.loads(text or "")
    except (json.JSONDecodeError, TypeError):
        return None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def utc_stamp() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def parse_size(s: str) -> int:
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([kmgt]?)i?b?\s*", s.lower())
    if not m:
        raise argparse.ArgumentTypeError(f"bad size {s!r} (use e.g. 512m, 4g)")
    mult = {"": 1, "k": KIB, "m": MIB, "g": GIB, "t": GIB * 1024}[m.group(2)]
    return int(float(m.group(1)) * mult)


def round_mib(n: float, step: int = 64) -> int:
    """Bytes rounded up to a multiple of `step` MiB."""
    return int(math.ceil(n / (step * MIB)) * step * MIB)


def fmt_mib(n: int | None) -> str:
    return "-" if n is None else f"{n / MIB:.1f}"


def git(repo: Path, *a: str, check: bool = False) -> str:
    return sh(["git", "-C", str(repo), *a], check=check).stdout.strip()


def save(path: Path, content) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, (dict, list)):
        path.write_text(json.dumps(content, indent=2, sort_keys=True, default=str) + "\n")
    elif isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content if content is not None else "")
    return path


# ---------------------------------------------------------------------------
# Host / VM facts
# ---------------------------------------------------------------------------

def vm_arch() -> str:
    arch = ctr("info", "--format", "{{.Host.Arch}}", check=False).stdout.strip()
    return arch or platform.machine().lower()


def rust_target() -> str:
    a = vm_arch()
    if a in ("arm64", "aarch64"):
        return "aarch64-unknown-linux-musl"
    if a in ("amd64", "x86_64"):
        return "x86_64-unknown-linux-musl"
    raise SystemExit(f"scale: unsupported VM architecture {a!r}")


def vm_facts() -> dict:
    """MemTotal/MemAvailable, loadavg and CPU count of the kernel the containers run on.

    Read-only: `podman machine ssh cat ...` on a podman machine, or the local
    /proc on a Linux host.
    """
    remote = ctr("info", "--format", "{{.Host.ServiceIsRemote}}", check=False).stdout.strip() == "true"
    script = "cat /proc/meminfo; echo ==loadavg==; cat /proc/loadavg; echo ==nproc==; nproc; " \
             "echo ==uname==; uname -r"
    if remote:
        p = ctr("machine", "ssh", script, check=False, timeout=60)
        text = p.stdout
        if p.returncode != 0 or "MemAvailable" not in text:
            raise Refuse(f"cannot read the VM's /proc/meminfo via `{CTR} machine ssh`: {p.stderr.strip()[:300]}")
    else:
        p = sh(["sh", "-c", script], check=False)
        text = p.stdout
        if "MemAvailable" not in text:
            raise Refuse("cannot read /proc/meminfo")
    facts: dict = {"source": "podman machine ssh" if remote else "local /proc", "raw": text}
    for line in text.splitlines():
        k, _, v = line.partition(":")
        if k in ("MemTotal", "MemAvailable", "MemFree", "SwapTotal") and v.strip().endswith("kB"):
            facts[k] = int(v.split()[0]) * KIB
    sections = text.split("==loadavg==")
    if len(sections) == 2:
        rest = sections[1].split("==nproc==")
        facts["loadavg"] = rest[0].strip()
        if len(rest) == 2:
            nproc, _, uname = rest[1].partition("==uname==")
            facts["nproc"] = nproc.strip()
            facts["kernel"] = uname.strip()
    return facts


def kernel_oom_lines(container_id: str | None, since: float) -> tuple[str, list[str]]:
    """(source, kernel-log OOM-kill lines that name this container's cgroup). Read-only.

    `journalctl -k` as the machine user: on podman machine the user is in
    systemd-journal, and plain `dmesg` is refused there.
    """
    if not container_id:
        return "no container id", []
    remote = ctr("info", "--format", "{{.Host.ServiceIsRemote}}", check=False).stdout.strip() == "true"
    args = ["journalctl", "-k", "-q", "--no-pager", "-o", "short-iso", "-g", "oom-kill:",
            "--since", f"@{int(since)}"]
    try:
        p = ctr("machine", "ssh", " ".join(args), check=False, timeout=60) if remote else \
            sh(args, check=False, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"kernel log unavailable ({type(e).__name__})", []
    src = "journalctl -k" + (" via podman machine ssh" if remote else "")
    # journalctl -g exits 1 when nothing matches.
    if p.returncode not in (0, 1):
        return f"kernel log unavailable ({src}: rc {p.returncode}, {(p.stderr or '').strip()[:160]})", []
    return src, [scrub_kernel_line(ln) for ln in (p.stdout or "").splitlines() if f"libpod-{container_id}" in ln]


# Host identity in a memcg oom-kill line: the machine user's uid in the
# systemd slice path, and the task's uid.
KERNEL_UID_RES = ((re.compile(r"user-\d+\.slice"), "user-N.slice"),
                  (re.compile(r"user@\d+\.service"), "user@N.service"),
                  (re.compile(r"\buid=\d+"), "uid=N"))


def scrub_kernel_line(line: str) -> str:
    """A `journalctl -o short-iso` line without the host name or uids (SEC-005).

    The line is `<timestamp> <hostname> kernel: oom-kill:...`; only the
    timestamp and the `oom-kill:` message are kept.
    """
    ts, _, rest = line.partition(" ")
    at = rest.find("oom-kill:")
    msg = rest[at:] if at >= 0 else "(no oom-kill: message)"
    for pat, repl in KERNEL_UID_RES:
        msg = pat.sub(repl, msg)
    return f"{ts} kernel: {msg}"


def dut_exit_reason(alive: dict, cg_oom_kill: int, kernel: tuple[str, list[str]]) -> dict:
    """Why the DUT stopped. podman's OOMKilled alone is not reliable: memcg
    OOM kills were seen with OOMKilled=False and exit code 137 (SIGKILL), so
    137, a kernel-log memcg OOM kill of this container, or the cgroup's
    oom_kill counter each count as an OOM kill. Every piece is recorded."""
    src, lines = kernel
    code = alive.get("exit_code")
    evidence = []
    if alive.get("oom_killed"):
        evidence.append("podman OOMKilled=True")
    if lines:
        evidence.append(f"kernel log ({src}): {len(lines)} memcg oom-kill line(s) for this container")
    if cg_oom_kill:
        evidence.append(f"cgroup memory.events oom_kill={cg_oom_kill} at the last snapshot")
    if code == 137:
        evidence.append("exit code 137 (SIGKILL, which the memcg OOM killer sends)"
                        + ("" if alive.get("oom_killed") else f"; podman says OOMKilled={alive.get('oom_killed')}"))
    oom = bool(evidence)
    if not lines:
        evidence.append(f"no kernel-log oom-kill line for it ({src})")
    if not oom:
        evidence.insert(0, f"exit code {code}")
    return {"verdict": "oom" if oom else "exited", "reason": "; ".join(evidence), "exit_code": code,
            "podman_oom_killed": alive.get("oom_killed"), "status": alive.get("status"),
            "kernel_log_source": src, "kernel_log_lines": lines[:4]}


def containers() -> list[dict]:
    j = jload(ctr("ps", "-a", "--format", "json", check=False).stdout) or []
    out = []
    for c in j if isinstance(j, list) else []:
        names = c.get("Names") or []
        out.append({"name": names[0] if names else c.get("Id", "")[:12], "state": c.get("State"),
                    "image": c.get("Image"), "labels": c.get("Labels") or {}})
    return out


def allowed(name: str, globs: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(name, g) for g in globs)


def foreign_running(cs: list[dict], run_id: str) -> list[str]:
    """Running containers this run did not create (another scale run's
    included: only our own run id label makes a container ours)."""
    return sorted(c["name"] for c in cs if c["state"] == "running" and c["labels"].get(LABEL) != run_id)


def labelled() -> dict[str, dict[str, list[str]]]:
    """Containers ("name (state)") and networks carrying LABEL, by run id."""
    out: dict[str, dict[str, list[str]]] = {}
    for c in containers():
        rid = c["labels"].get(LABEL)
        if rid is not None:
            out.setdefault(rid, {"containers": [], "networks": []})["containers"].append(
                f"{c['name']} ({c['state']})")
    nets = jload(ctr("network", "ls", "--filter", f"label={LABEL}", "--format", "json", check=False).stdout) or []
    for n in nets if isinstance(nets, list) else []:
        rid = (n.get("labels") or n.get("Labels") or {}).get(LABEL)
        if rid is not None:
            out.setdefault(rid, {"containers": [], "networks": []})["networks"].append(
                str(n.get("name") or n.get("Name")))
    return out


def others_usage(names: list[str]) -> list[dict]:
    """Name and usage of containers this tool did not create (read-only)."""
    if not names:
        return []
    j = jload(ctr("stats", "--no-stream", "--format", "json", *names, check=False, timeout=60).stdout)
    out = []
    for s in j if isinstance(j, list) else []:
        out.append({k: s.get(k) for k in ("name", "mem_usage", "mem_percent", "cpu_percent", "cpu_time")
                    if k in s})
    return out


GO_DURATION_RE = re.compile(r"(?:\d+(?:\.\d+)?(?:h|ms|us|µs|ns|m|s))+")
GO_DURATION_PART_RE = re.compile(r"(\d+(?:\.\d+)?)(h|ms|us|µs|ns|m|s)")
GO_DURATION_S = {"h": 3600.0, "m": 60.0, "s": 1.0, "ms": 1e-3, "us": 1e-6, "µs": 1e-6, "ns": 1e-9}
HUMAN_SIZE_RE = re.compile(r"\s*(\d+(?:\.\d+)?)\s*([kKMGT]i?B|B)\s*")
HUMAN_SIZE_B = {"b": 1, "kb": 10**3, "mb": 10**6, "gb": 10**9, "tb": 10**12,
                "kib": 1 << 10, "mib": 1 << 20, "gib": 1 << 30, "tib": 1 << 40}


def parse_go_duration(s) -> float | None:
    """Seconds in a Go duration string such as `12m20.46s` (`podman stats` cpu_time)."""
    if not isinstance(s, str) or not GO_DURATION_RE.fullmatch(s):
        return None
    return sum(float(v) * GO_DURATION_S[u] for v, u in GO_DURATION_PART_RE.findall(s))


def parse_human_size(s) -> int | None:
    """Bytes in a `podman stats` size such as `815.8MB` (decimal units; KiB-style too)."""
    m = HUMAN_SIZE_RE.fullmatch(s) if isinstance(s, str) else None
    return int(float(m.group(1)) * HUMAN_SIZE_B[m.group(2).lower()]) if m else None


def parse_pct(s) -> float | None:
    try:
        return float(s.strip().removesuffix("%")) if isinstance(s, str) else None
    except ValueError:
        return None


def usage_total(usage: list[dict]) -> dict:
    """The sum of `others_usage()` entries, with no names."""
    tot = {"containers": len(usage), "mem_bytes": 0, "cpu_percent": 0.0, "cpu_time_s": 0.0, "unparsed": 0}
    for u in usage:
        mem = parse_human_size(str(u.get("mem_usage") or "").partition("/")[0])
        cpu, t = parse_pct(u.get("cpu_percent")), parse_go_duration(u.get("cpu_time"))
        if None in (mem, cpu, t):
            tot["unparsed"] += 1
        tot["mem_bytes"] += mem or 0
        tot["cpu_percent"] += cpu or 0.0
        tot["cpu_time_s"] += t or 0.0
    tot["cpu_percent"] = round(tot["cpu_percent"], 2)
    tot["cpu_time_s"] = round(tot["cpu_time_s"], 3)
    return tot


def others_record(cs: list[dict], run_id: str, globs: list[str], names: bool) -> dict:
    """Containers this run did not create, for host-load context (read-only).

    SEC-005 (data minimisation): by default only counts and their total
    `podman stats` usage are kept, because the bundle may be shared and the
    other workloads on the host are none of its business. `run
    --record-host-names` adds the names and per-container usage.
    """
    not_ours = [c for c in cs if c["labels"].get(LABEL) != run_id]
    running = [c for c in not_ours if c["state"] == "running"]
    running_names = sorted(c["name"] for c in running)
    usage = others_usage(running_names)
    rec = {"not_ours": len(not_ours), "running": len(running),
           "running_allowed": sum(1 for c in running if allowed(c["name"], globs)),
           "running_other_scale_runs": sum(1 for c in running if LABEL in c["labels"]),
           "running_usage_total": usage_total(usage), "names_recorded": names}
    if names:
        rec.update(names=sorted(c["name"] for c in not_ours), running_names=running_names, running_usage=usage)
    return rec


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------

def content_sha256(src: Path) -> tuple[str, int]:
    """sha256 over (path, file sha256) of every tracked and untracked, not
    ignored file: identifies exactly the tree a worktree build used."""
    p = subprocess.run(["git", "-C", str(src), "ls-files", "-z", "-co", "--exclude-standard"],
                       capture_output=True, check=False)
    if p.returncode != 0:
        raise SystemExit(f"scale: {src} is not a git work tree")
    files = sorted({f for f in p.stdout.decode("utf-8", "surrogateescape").split("\0") if f})
    h = hashlib.sha256()
    n = 0
    for f in files:
        fp = src / f
        if fp.is_file() and not fp.is_symlink():
            h.update(f.encode("utf-8", "surrogateescape") + b"\0" + sha256_file(fp).encode() + b"\n")
            n += 1
    return h.hexdigest(), n


def source_record(src: Path) -> dict:
    head = git(src, "rev-parse", "HEAD")
    status = sh(["git", "-C", str(src), "status", "--porcelain=v1", "--untracked-files=all"], check=False).stdout
    diff = subprocess.run(["git", "-C", str(src), "diff", "--binary", "HEAD"], capture_output=True).stdout
    content, nfiles = content_sha256(src)
    return {"mode": "worktree", "path": str(src), "commit": head, "commit_tree": git(src, "rev-parse", "HEAD^{tree}"),
            "branch": git(src, "rev-parse", "--abbrev-ref", "HEAD"),
            "dirty_files": [ln for ln in status.splitlines() if ln], "diff_vs_head_sha256": sha256_bytes(diff),
            "content_sha256": content, "content_files": nfiles,
            "note": "content_sha256 covers tracked and untracked, non-ignored files as built"}


def export_commit(rev: str, cargo_lock: Path | None) -> tuple[Path, dict]:
    commit = git(REPO, "rev-parse", "--verify", f"{rev}^{{commit}}")
    if not commit:
        raise SystemExit(f"scale: unknown commit {rev!r}")
    tree = git(REPO, "rev-parse", f"{commit}^{{tree}}")
    dest = REPO / "target" / "scale-src" / commit[:12]
    # Where the export's Cargo.lock came from, written when it is placed.
    lock_marker = dest / ".scale-cargo-lock-source"
    fresh = not (dest / ".scale-export-complete").is_file()
    if fresh:
        if dest.exists():
            shutil.rmtree(dest)
        dest.mkdir(parents=True)
        tar = subprocess.run(["git", "-C", str(REPO), "archive", "--format=tar", commit],
                             capture_output=True, check=True).stdout
        with tarfile.open(fileobj=io.BytesIO(tar)) as tf:
            tf.extractall(dest, filter="data")
        (dest / ".scale-export-complete").write_text(commit + "\n")
    lock_src = cargo_lock or (REPO / "Cargo.lock")
    if not (dest / "Cargo.lock").is_file() or cargo_lock:
        if not lock_src.is_file():
            raise SystemExit("scale: Cargo.lock is gitignored and none was found; pass --cargo-lock")
        shutil.copy2(lock_src, dest / "Cargo.lock")
        lock_note = f"copied from {lock_src}"
        lock_marker.write_text(lock_note + "\n")
    elif fresh:
        lock_note = "in the commit"
        lock_marker.write_text(lock_note + "\n")
    else:
        # A reused export keeps the lock placed when it was made, which may
        # not be the work tree's lock now (REL-5).
        first = lock_marker.read_text().strip() if lock_marker.is_file() else "source not recorded"
        lock_note = f"from the cached export {dest}, reused (when the export was made: {first})"
        here = REPO / "Cargo.lock"
        if here.is_file() and sha256_file(here) != sha256_file(dest / "Cargo.lock"):
            lock_note += f"; differs from {here} now (pass --cargo-lock to use that)"
    return dest, {"mode": "commit", "path": str(dest), "commit": commit, "commit_tree": tree,
                  "dirty_files": [], "cargo_lock_source": lock_note}


def ensure_builder(target: str, ref: str) -> str:
    key = sha256_bytes((ref + sha256_file(HERE / "Dockerfile.dut")).encode())[:12]
    tag = f"localhost/{PREFIX}/builder:{target}-{key}"
    if ctr("image", "exists", tag, check=False).returncode != 0:
        log(f"building builder image {tag}")
        with tempfile.TemporaryDirectory(prefix="rbgp-scale-") as tmp:
            ctr("build", "-q", "--target", "builder", "-t", tag, "--build-arg", f"BUILDER_IMAGE={ref}",
                "-f", str(HERE / "Dockerfile.dut"), tmp, timeout=3600)
    return tag


def mem_guard(need: int, what: str) -> dict:
    facts = vm_facts()
    avail = facts.get("MemAvailable", 0)
    if need + GIB > avail:
        raise Refuse(f"{what}: needs {fmt_mib(need)} MiB + 1024 MiB headroom, the VM has "
                     f"{fmt_mib(avail)} MiB available")
    return facts


def workspace_members(src: Path) -> dict[str, str]:
    """Package name -> directory relative to src, of every workspace member."""
    manifest = src / "Cargo.toml"
    members: dict[str, str] = {}
    try:
        root = tomllib.loads(manifest.read_text(encoding="utf-8"))
        ws = root.get("workspace", {})
        dirs = {src} if "package" in root else set()
        for pat in ws.get("members", []):
            if any(c in pat for c in "*?["):
                dirs |= {d for d in src.glob(pat) if (d / "Cargo.toml").is_file()}
            else:
                dirs.add(src / pat)
        for d in sorted(dirs - {src / e for e in ws.get("exclude", [])}):
            manifest = d / "Cargo.toml"
            name = tomllib.loads(manifest.read_text(encoding="utf-8"))["package"]["name"]
            # The name goes into a shell script, as an argument of -p.
            if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]*", name):
                raise ValueError(f"bad package name {name!r}")
            members[name] = d.relative_to(src).as_posix()
    except (OSError, ValueError, KeyError, TypeError, AttributeError, NotImplementedError) as e:
        raise SystemExit(f"scale: cannot read the workspace members from {manifest}: {e!r}") from e
    if not members:
        raise SystemExit(f"scale: {manifest} lists no workspace members")
    return members


def build_script(target: str, feats: str, packages: list[str]) -> str:
    """The build container's shell script.

    Every source is mounted at /src and shares one target volume, and cargo
    judges freshness by mtime, so it can reuse a workspace crate compiled from
    another tree. Hence the clean of every member before the build. The lock
    keeps a concurrent build's clean and binary out of this one.
    """
    pkgs = " ".join(f"-p {p}" for p in packages)
    return (f"set -eu; exec 9> /target/.scale-build.lock; "
            f"flock -n 9 || {{ echo 'scale: waiting for another build on the target volume' >&2; flock 9; }}; "
            f"rustc -V > /out/toolchain.txt; cargo -V >> /out/toolchain.txt; "
            f"protoc --version >> /out/toolchain.txt; "
            f"cargo clean --release --locked --target {target} {pkgs}; "
            f"cargo build --release --locked -p rustybgpd --target {target} {feats} "
            f"--message-format=json-render-diagnostics > /out/cargo-messages.jsonl; "
            f"cp /target/{target}/release/rustybgpd /out/rustybgpd.new")


def check_compiled(lines: list[str], members: dict[str, str]) -> list[str]:
    """Names of the workspace crates this build compiled; SystemExit if cargo reused one.

    Workspace crates are known by manifest path: a third-party crate could
    have the same name. A path crate that is not a listed member goes by its
    directory.
    """
    names = {d: n for n, d in members.items()}
    compiled, reused = set(), set()
    try:
        for ln in lines:
            m = json.loads(ln) if ln.startswith("{") else {}
            if m.get("reason") != "compiler-artifact" or not m["manifest_path"].startswith("/src/"):
                continue
            d = Path(m["manifest_path"]).parent.relative_to("/src").as_posix()
            (compiled if m.get("fresh") is False else reused).add(names.get(d, d))
    except (ValueError, KeyError, AttributeError) as e:
        raise SystemExit(f"scale: cannot read cargo's build messages: {e!r}") from e
    if reused:
        raise SystemExit(f"scale: cargo reused workspace crates, maybe from another source tree: "
                         f"{', '.join(sorted(reused))}; binary discarded")
    if "rustybgpd" not in compiled:
        raise SystemExit("scale: cargo did not report compiling rustybgpd; binary discarded")
    return sorted(compiled)


def check_source_unchanged(src: Path, srcrec: dict) -> None:
    """SystemExit if the source is no longer what srcrec says.

    /src is a live mount, and a build can wait a long time for the lock: an
    edit in between would be compiled under the hash taken before it.
    """
    lock = src / "Cargo.lock"
    same = lock.is_file() and sha256_file(lock) == srcrec["cargo_lock_sha256"]
    if same and srcrec["mode"] == "worktree":
        same = content_sha256(src)[0] == srcrec["content_sha256"]
    if not same:
        raise SystemExit(f"scale: the source {src} changed during the build (an edit, or a --build-out inside it "
                         f"that git does not ignore); binary discarded")


def build(a: argparse.Namespace, run_id: str) -> tuple[Path, dict]:
    target = rust_target()
    ref = a.builder_image or BUILDER_IMAGES.get(target)
    if not ref:
        raise SystemExit(f"scale: no pinned builder image for {target}; pass --builder-image <ref@sha256:...>")
    if "@sha256:" not in ref:
        raise SystemExit("scale: --builder-image must be pinned by digest (name@sha256:...)")
    features = sorted(set(f.strip() for f in (a.features or "").split(",") if f.strip()))
    for f in features:
        if not re.fullmatch(r"[A-Za-z0-9_-]+", f):
            raise SystemExit(f"scale: bad feature name {f!r}")
    if a.from_commit:
        src, srcrec = export_commit(a.from_commit, Path(a.cargo_lock) if a.cargo_lock else None)
        srcid = srcrec["commit"][:12]
    else:
        src = Path(a.src).resolve() if a.src else REPO
        srcrec = source_record(src)
        srcid = ("w" + srcrec["content_sha256"][:11]) if srcrec["dirty_files"] else srcrec["commit"][:12]
    lock = src / "Cargo.lock"
    if not lock.is_file():
        raise SystemExit(f"scale: {lock} missing (Cargo.lock is gitignored; --locked needs it)")
    srcrec["cargo_lock_sha256"] = sha256_file(lock)
    members = workspace_members(src)
    fs = "+".join(features) or "default"
    out = Path(a.build_out).resolve() if a.build_out else REPO / "target" / "scale-build" / f"{srcid}-{fs}"
    out.mkdir(parents=True, exist_ok=True)
    facts = mem_guard(a.build_mem, "build")
    builder = ensure_builder(target, ref)
    feats = f"--features {','.join('rustybgpd/' + f for f in features)}" if features else ""
    script = build_script(target, feats, list(members))
    name = f"{PREFIX}-build-{os.getpid()}"
    log(f"compiling rustybgpd ({fs}, lto={a.lto}) from {srcrec['mode']} {srcid} into {out}")
    t0 = time.time()
    try:
        ctr("run", "--rm", "--name", name, "--label", f"{LABEL}={run_id}", "--security-opt", "no-new-privileges",
            "--cap-drop", "ALL", "--memory", str(a.build_mem), "--memory-swap", str(a.build_mem),
            "--pids-limit", "4096",
            "-v", f"{src}:/src:ro", "-v", f"{out}:/out", "-v", f"{a.registry_volume}:/root/.cargo/registry",
            "-v", f"{PREFIX}-target-{target}:/target", "-e", "CARGO_TARGET_DIR=/target",
            "-e", f"CARGO_PROFILE_RELEASE_LTO={a.lto}", "-e", f"CARGO_BUILD_JOBS={a.jobs}",
            "-w", "/src", builder, "sh", "-c", script, capture=False, timeout=7200)
    except (KeyboardInterrupt, subprocess.TimeoutExpired):
        ctr("rm", "-f", "-t", "0", name, check=False)
        raise
    new = out / "rustybgpd.new"
    if not new.is_file():
        raise SystemExit("scale: build produced no binary")
    try:
        compiled = check_compiled((out / "cargo-messages.jsonl").read_text(encoding="utf-8").splitlines(), members)
        check_source_unchanged(src, srcrec)
    except BaseException:
        new.unlink()  # the previous binary and its record stay
        raise
    binary = out / "rustybgpd"
    new.replace(binary)
    rec = {"schema": SCHEMA, "binary": str(binary), "binary_sha256": sha256_file(binary),
           "binary_size": binary.stat().st_size, "target": target, "profile": "release", "lto": a.lto,
           "features": features, "source": srcrec, "compiled_workspace_crates": compiled,
           "workspace_crates_not_built": sorted(set(members) - set(compiled)),
           "builder_image": {"ref": ref, "tag": builder,
           "id": ctr("image", "inspect", builder, "--format", "{{.Id}}", check=False).stdout.strip()},
           "toolchain": (out / "toolchain.txt").read_text().strip() if (out / "toolchain.txt").is_file() else None,
           "built_at": utc_stamp(), "build_seconds": round(time.time() - t0, 1),
           "build_mem_limit": a.build_mem, "vm_mem_available_at_start": facts.get("MemAvailable"),
           "build_run_id": run_id,
           "driver_sha256": sha256_file(Path(__file__))}
    save(out / "rustybgpd.build.json", rec)
    log(f"binary {binary} sha256 {rec['binary_sha256']}")
    return binary, rec


def cmd_build(a: argparse.Namespace) -> int:
    try:
        binary, rec = build(a, f"build-{utc_stamp()}-{os.getpid()}")
    except Refuse as e:
        log(f"refused: {e}")
        return 3
    print(json.dumps({"binary": str(binary), "sha256": rec["binary_sha256"], "features": rec["features"],
                      "source": {k: rec["source"].get(k) for k in ("mode", "commit", "content_sha256")}}))
    return 0


# ---------------------------------------------------------------------------
# Images
# ---------------------------------------------------------------------------

def ensure_images(binary: Path) -> dict:
    bsha = sha256_file(binary)
    dut_tag = f"localhost/{PREFIX}/dut:{sha256_bytes((bsha + sha256_file(HERE / 'Dockerfile.dut')).encode())[:16]}"
    gen_key = sha256_file(HERE / "scalegen.py") + sha256_file(HERE / "Dockerfile.gen")
    gen_tag = f"localhost/{PREFIX}/gen:{sha256_bytes(gen_key.encode())[:16]}"
    with tempfile.TemporaryDirectory(prefix="rbgp-scale-") as tmp:
        t = Path(tmp)
        if ctr("image", "exists", dut_tag, check=False).returncode != 0:
            (t / "dut").mkdir()
            shutil.copy2(binary, t / "dut" / "rustybgpd")
            log(f"building image {dut_tag}")
            ctr("build", "-q", "--target", "dut", "-t", dut_tag, "-f", str(HERE / "Dockerfile.dut"),
                str(t / "dut"), timeout=1800)
        if ctr("image", "exists", gen_tag, check=False).returncode != 0:
            (t / "gen").mkdir()
            shutil.copy2(HERE / "scalegen.py", t / "gen" / "scalegen.py")
            log(f"building image {gen_tag}")
            ctr("build", "-q", "-t", gen_tag, "-f", str(HERE / "Dockerfile.gen"), str(t / "gen"), timeout=1800)
    ids = {}
    for tag in (dut_tag, gen_tag):
        ids[tag] = ctr("image", "inspect", tag, "--format", "{{.Id}}", check=False).stdout.strip()
    return {"dut": dut_tag, "gen": gen_tag, "ids": ids, "binary_sha256": bsha}


# ---------------------------------------------------------------------------
# Child processes (podman exec -i ... scalegen.py)
# ---------------------------------------------------------------------------

class Proc:
    """One scalegen process in a container; its stdout is a stream of JSON events."""

    def __init__(self, name: str, container: str, argv: list[str], evdir: Path):
        self.name = name
        self.events: list[dict] = []
        self.cv = threading.Condition()
        self.eof = False
        self._jsonl = (evdir / f"{name}.jsonl").open("w")
        self.err_path = evdir / f"{name}.stderr"
        self._err = self.err_path.open("w")
        cmd = [CTR, "exec", "-i", container, "python3", "-I", "-B", "/opt/scale/scalegen.py", *argv]
        self._jsonl.write(json.dumps({"event": "_argv", "argv": cmd}) + "\n")
        self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self._err,
                                  text=True, bufsize=1)
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        assert self.p.stdout is not None
        for line in self.p.stdout:
            self._jsonl.write(line)
            j = jload(line)
            if isinstance(j, dict) and "event" in j:
                with self.cv:
                    self.events.append(j)
                    self.cv.notify_all()
        self._jsonl.flush()
        with self.cv:
            self.eof = True
            self.cv.notify_all()

    def mark(self) -> int:
        with self.cv:
            return len(self.events)

    def failure(self, ev: dict | None) -> str:
        """`ev` from a failed wait, explained when it is None (EOF or timeout)."""
        if ev is not None:
            return json.dumps(ev)[:400]
        rc = self.p.poll()
        try:
            err = self.err_path.read_text(errors="replace")[-600:].strip()
        except OSError:
            err = ""
        how = f"exited with rc {rc}" if rc is not None else "no event before the timeout"
        return f"None ({how}; stderr: {err!r}){ssh_hint(err)}"

    def send(self, line: str) -> bool:
        try:
            assert self.p.stdin is not None
            self.p.stdin.write(line + "\n")
            self.p.stdin.flush()
            return True
        except (OSError, ValueError):
            return False

    FATAL = ("error", "notification", "session_down")

    def wait(self, event: str, since: int = 0, timeout: float = 60.0) -> dict | None:
        """The first `event` at index >= since. A fatal event or EOF ends the wait early
        and is returned (or None on EOF/timeout)."""
        deadline = time.monotonic() + timeout
        with self.cv:
            while True:
                for ev in self.events[since:]:
                    if ev.get("event") == event or ev.get("event") in self.FATAL:
                        return ev
                if self.eof:
                    return None
                left = deadline - time.monotonic()
                if left <= 0:
                    return None
                self.cv.wait(min(left, 1.0))

    def request(self, cmd: str, reply: str, timeout: float = 30.0) -> dict | None:
        i = self.mark()
        if not self.send(cmd):
            return None
        return self.wait(reply, i, timeout)

    def last(self, event: str) -> dict | None:
        with self.cv:
            for ev in reversed(self.events):
                if ev.get("event") == event:
                    return ev
        return None

    def stop(self, cmd: str = "close", timeout: float = 15.0) -> None:
        if self.p.poll() is None:
            self.send(cmd)
            try:
                if self.p.stdin:
                    self.p.stdin.close()
            except OSError:
                pass
            try:
                self.p.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.p.kill()
        with self.cv:
            self.cv.wait_for(lambda: self.eof, timeout=5)
        self._jsonl.close()
        self._err.close()


def ok_event(ev: dict | None, want: str) -> bool:
    return bool(ev) and ev.get("event") == want


# ---------------------------------------------------------------------------
# Snapshots
# ---------------------------------------------------------------------------

def parse_snapshot(text: str) -> dict:
    sec: dict[str, str] = {}
    cur = None
    for line in text.splitlines():
        if line.startswith("==> "):
            cur = line[4:].strip()
            sec[cur] = ""
        elif cur:
            sec[cur] += line + "\n"
    s: dict = {"files_ok": {k: "No such file" not in v and "Permission denied" not in v for k, v in sec.items()}}
    up = sec.get("/proc/uptime", "").split()
    s["boot"] = float(up[0]) if up else None
    s["loadavg"] = sec.get("/proc/loadavg", "").strip()
    stat = sec.get("/proc/1/stat", "")
    if ")" in stat:
        rest = stat.rpartition(")")[2].split()
        if len(rest) > 12:
            s["utime_ticks"], s["stime_ticks"] = int(rest[11]), int(rest[12])
            s["cpu_ticks"] = s["utime_ticks"] + s["stime_ticks"]
            s["comm"] = stat[stat.find("(") + 1: stat.rfind(")")]
    for line in sec.get("/proc/1/status", "").splitlines():
        k, _, v = line.partition(":")
        if k in ("VmRSS", "VmHWM", "VmPeak", "VmSize", "RssAnon", "RssFile", "RssShmem") and v.strip().endswith("kB"):
            s[k] = int(v.split()[0]) * KIB
        elif k == "Threads":
            s["Threads"] = int(v.strip() or 0)
    for line in sec.get("/proc/1/smaps_rollup", "").splitlines():
        k, _, v = line.partition(":")
        if k in ("Rss", "Pss", "Anonymous", "Pss_Anon") and v.strip().endswith("kB"):
            s["smaps_" + k] = int(v.split()[0]) * KIB
    for f, key in (("/sys/fs/cgroup/memory.current", "cg_memory_current"),
                   ("/sys/fs/cgroup/memory.peak", "cg_memory_peak"),
                   ("/sys/fs/cgroup/memory.max", "cg_memory_max")):
        v = sec.get(f, "").strip()
        s[key] = int(v) if v.isdigit() else v or None
    for f, prefix in (("/sys/fs/cgroup/memory.stat", "cg_stat_"), ("/sys/fs/cgroup/memory.events", "cg_events_"),
                      ("/sys/fs/cgroup/cpu.stat", "cg_cpu_")):
        for line in sec.get(f, "").splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1].isdigit():
                s[prefix + parts[0]] = int(parts[1])
    return s


# ---------------------------------------------------------------------------
# Lock statistics (feature build only)
# ---------------------------------------------------------------------------

LOCK_RE = re.compile(r"shard-lock-stats (\{.*\})\s*$")
LOCK_BASE_RE = re.compile(r"floor\(log2\(ns\)\) = (\d+) \+ i")


def lock_phases(lines: list[str], marks: list[tuple[str, int]]) -> dict:
    """Per-phase deltas of the cumulative shard-lock-stats lines.

    marks: (snapshot tag, number of DUT log lines at that snapshot). The
    phase between two marks gets the difference of the last line per (site,
    shard) before each mark. A cumulative max that grew inside the phase is
    the phase max; otherwise the phase max is bounded by the highest
    histogram bucket that grew.
    """
    base = 10
    for ln in lines:
        m = LOCK_BASE_RE.search(ln)
        if m:
            base = int(m.group(1))
            break
    cum: dict[tuple, dict] = {}
    at: list[dict] = []
    mi = 0
    for i, ln in enumerate(lines + [""]):
        while mi < len(marks) and marks[mi][1] <= i:
            at.append({k: dict(v) for k, v in cum.items()})
            mi += 1
        m = LOCK_RE.search(ln)
        if m:
            j = jload(m.group(1))
            if isinstance(j, dict):
                cum[(str(j.get("site")), int(j.get("shard", -1)))] = j
    while len(at) < len(marks):
        at.append({k: dict(v) for k, v in cum.items()})

    def delta(a: dict, b: dict) -> dict:
        out = {}
        for k in ("n", "held", "hold_sum_ns", "wait_sum_ns"):
            out[k] = int(b.get(k, 0)) - int(a.get(k, 0))
        for kind in ("hold", "wait"):
            ha, hb = a.get(f"{kind}_hist") or [], b.get(f"{kind}_hist") or []
            hd = [int(x) - int(ha[i] if i < len(ha) else 0) for i, x in enumerate(hb)]
            out[f"{kind}_hist"] = hd
            mx_a, mx_b = int(a.get(f"{kind}_max_ns", 0)), int(b.get(f"{kind}_max_ns", 0))
            if mx_b > mx_a:
                out[f"{kind}_max_ns"] = mx_b
                out[f"{kind}_max_exact"] = True
            else:
                top = max((i for i, x in enumerate(hd) if x > 0), default=None)
                out[f"{kind}_max_ns"] = None if top is None else (1 << (base + top + 1))
                out[f"{kind}_max_exact"] = False
        return out

    phases = {}
    for (tag_a, _), (tag_b, _), ca, cb in zip(marks, marks[1:], at, at[1:]):
        per_site: dict[str, dict] = {}
        for key, vb in cb.items():
            d = delta(ca.get(key, {}), vb)
            # A hold that started in an earlier phase ends in this one with
            # no new acquisition (n), only a completed hold (held).
            if d["n"] <= 0 and d["held"] <= 0:
                continue
            s = per_site.setdefault(key[0], {"n": 0, "held": 0, "hold_sum_ns": 0, "hold_max_ns": 0,
                                             "wait_max_ns": 0, "hold_hist": [], "shards": {}})
            s["n"] += d["n"]
            s["held"] += d["held"]
            s["hold_sum_ns"] += d["hold_sum_ns"]
            for kind in ("hold", "wait"):
                s[f"{kind}_max_ns"] = max(s[f"{kind}_max_ns"], d[f"{kind}_max_ns"] or 0)
            hh = d["hold_hist"]
            s["hold_hist"] = [x + (s["hold_hist"][i] if i < len(s["hold_hist"]) else 0) for i, x in enumerate(hh)]
            s["shards"][str(key[1])] = {"n": d["n"], "held": d["held"], "hold_max_ns": d["hold_max_ns"],
                                        "hold_max_exact": d["hold_max_exact"]}
        phases[f"{tag_a}..{tag_b}"] = per_site
    return {"hist_base_log2": base, "phases": phases}


def timed_results(evs: list[dict], what: str, ctl_limit: int) -> tuple[list, list[str]]:
    """(wall time per ctl `time` call, None for a failed call; failure descriptions).

    A GoBGP CLI killed by the ctl container's memory limit (rc -9, or 137
    when podman exec lost the whole process) is a failure: the time until the
    kill is not a `what` time.
    """
    times: list = []
    fails: list[str] = []
    for e in evs:
        ev = e.get("event")
        if ev not in ("timed", "error"):
            continue
        rc = e.get("rc")
        if ev == "timed" and rc == 0:
            times.append(e.get("wall_s"))
            continue
        if ev == "timed":
            times.append(None)
        why = f"rc {rc}"
        if rc in (-9, 137):
            why += f" (SIGKILL: most likely the ctl container's memory limit, {fmt_mib(ctl_limit)} MiB; --ctl-mem)"
        elif isinstance(rc, int) and rc < 0:
            why += f" (killed by signal {-rc})"
        tail = str(e.get("stderr_tail") or e.get("stderr") or e.get("detail") or "").strip()[-200:]
        fails.append(f"{what} failed, {why}" + (f": {tail!r}" if tail else "") + ssh_hint(tail))
    if not times and not fails:
        fails.append(f"{what}: no result from the ctl container")
    return times, fails


def finite(v) -> bool:
    """A JSON number that is a finite float (huge ints and NaN/Infinity are not)."""
    try:
        return math.isfinite(float(v))
    except (OverflowError, TypeError, ValueError):
        return False


def check_result(r, where: str) -> None:
    """Raises ValueError unless `r` has the results.json shape `aggregate` reads."""
    if not isinstance(r, dict):
        raise ValueError(f"{where}: results.json is {type(r).__name__}, not an object")
    if not isinstance(r.get("ok", False), bool):
        raise ValueError(f"{where}: `ok` is {type(r['ok']).__name__}, not a boolean")
    derived = r.get("derived")
    if derived is None and r.get("ok"):
        raise ValueError(f"{where}: an ok run without `derived`")
    if derived is not None and not isinstance(derived, dict):
        raise ValueError(f"{where}: `derived` is {type(derived).__name__}, not an object")
    for k, v in (derived or {}).items():
        if isinstance(v, (int, float)) and not isinstance(v, bool) and not finite(v):
            raise ValueError(f"{where}: derived {k!r} is not a finite number ({v!r})")
    flags = r.get("flags")
    if flags is not None and not isinstance(flags, list):
        raise ValueError(f"{where}: `flags` is {type(flags).__name__}, not a list")


def json_strict(text: str):
    """json.loads that refuses NaN, Infinity and -Infinity (not JSON, RFC 8259 §6)."""
    def bad(c: str):
        raise ValueError(f"non-finite number {c} is not JSON")
    return json.loads(text, parse_constant=bad)


def md_cell(v) -> str:
    """`v` as one Markdown table cell or list item: `|` escaped, no line breaks."""
    return " ".join(str(v).replace("\\", "\\\\").replace("|", "\\|").splitlines())


def aggregate(results: list[dict]) -> dict:
    """n, median, min, max and spread of every `derived` number over runs.

    With jemalloc's default decay a phase transient (`*_hwm_over_start`) is
    either real or absorbed by pages jemalloc had retained, and then reads
    about 0 or slightly negative. It is all or nothing per run, so a median
    over a mix is wrong: values <= 0 are left out and counted as `absorbed`.
    Runs that are not ok are left out and listed.

    Bundles are input like any other: `check_result` rejects a malformed
    one with a ValueError before anything is computed (SEC-008).
    """
    for i, r in enumerate(results):
        check_result(r, f"result {i}")

    def num(v) -> bool:
        return isinstance(v, (int, float)) and not isinstance(v, bool)

    used = [r for r in results if r.get("ok")]
    shapes = sorted({json.dumps(r.get("shape"), sort_keys=True) for r in used})
    out: dict = {"runs": len(results), "used": [r.get("run_id") for r in used],
                 "left_out": {str(r.get("run_id")): r.get("error") or (r.get("flags") or ["not ok"])[0]
                              for r in results if not r.get("ok")},
                 "mixed_shapes": len(shapes) > 1, "metrics": {}}
    keys = sorted({k for r in used for k, v in (r.get("derived") or {}).items() if num(v)})
    for k in keys:
        vals = [r["derived"][k] for r in used if num((r.get("derived") or {}).get(k))]
        m: dict = {}
        if k.endswith("_hwm_over_start"):
            m["absorbed"] = sum(1 for v in vals if v <= 0)
            vals = [v for v in vals if v > 0]
        med = statistics.median(vals) if vals else None
        if med is not None and not finite(med):
            raise ValueError(f"derived {k!r}: the median of {vals!r} is not a finite number")
        try:
            spread = (max(vals) - min(vals)) * 100 / med if vals and med else None
        except OverflowError:
            spread = None
        m.update(n=len(vals), median=med, min=min(vals, default=None), max=max(vals, default=None),
                 spread_pct=round(spread, 1) if spread is not None and finite(spread) else None)
        out["metrics"][k] = m
    return out


def cmd_aggregate(a: argparse.Namespace) -> int:
    results = []
    for b in a.bundles:
        f = Path(b) / "results.json"
        try:
            r = json_strict(f.read_text())
        except (OSError, UnicodeDecodeError, ValueError, RecursionError) as e:
            # json.JSONDecodeError is a ValueError.
            log(f"aggregate: {f}: {type(e).__name__}: {e}")
            return 2
        try:
            check_result(r, str(f))
        except ValueError as e:
            log(f"aggregate: {e}")
            return 2
        results.append(r)
    try:
        agg = aggregate(results)
    except ValueError as e:
        log(f"aggregate: {e}")
        return 2
    if agg["mixed_shapes"]:
        log("warning: the bundles have different shapes; their medians do not mean much")
    print(json.dumps(agg, indent=2, sort_keys=True, allow_nan=False) if a.json else aggregate_markdown(agg))
    return 0


def aggregate_markdown(agg: dict) -> str:
    md = [f"{len(agg['used'])} of {agg['runs']} run(s) used" + (" (mixed shapes)" if agg["mixed_shapes"] else "")]
    md += [f"- left out {md_cell(rid)}: {md_cell(why)}" for rid, why in agg["left_out"].items()]
    md += ["", "| derived | n | median | min | max | spread % | absorbed (<= 0, not in the median) |",
           "| --- | --- | --- | --- | --- | --- | --- |"]
    md += [f"| {md_cell(k)} | {m['n']} | {m['median']} | {m['min']} | {m['max']} | {m['spread_pct']} | "
           f"{m.get('absorbed', '')} |" for k, m in agg["metrics"].items()]
    return "\n".join(md)


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

class Run:
    def __init__(self, a: argparse.Namespace):
        self.a = a
        self.run_id = f"{utc_stamp()}-{os.getpid()}"
        n = a.prefixes
        self.space = n * a.senders if a.disjoint else n
        self.paths = 1 if a.disjoint else a.senders
        self.fam_cli = "ipv4" if a.family == "v4" else "vpnv4"
        out = Path(a.out).resolve() if a.out else \
            REPO / "target" / "scale-runs" / f"{utc_stamp()}-{a.family}-{n}-p{a.senders}-r{a.sinks}"
        if out.exists() and any(out.iterdir()):
            raise SystemExit(f"scale: output directory {out} is not empty")
        self.out = out
        (out / "events").mkdir(parents=True, exist_ok=True)
        (out / "snapshots").mkdir(exist_ok=True)
        self.procs: dict[str, Proc] = {}
        self.snaps: list[dict] = []
        self.log_marks: list[tuple[str, int]] = []
        self.lock_enabled = False
        self.phases: dict[str, dict] = {}
        self.steps: list[dict] = []
        self.flags: list[str] = []  # problems: the run is not ok
        self.notes: list[str] = []  # classifications (receiver_bound, monotonic peaks)
        # Containers not ours and not allowed that ran during the run; the
        # bundle keeps their names only with --record-host-names (SEC-005).
        self.not_quiet: list[str] = []
        self.ctl: dict = {}
        self.env: dict = {}
        self.dut_exit: dict | None = None  # why the DUT stopped, when it did
        self.t_created = time.time()
        self.created = False
        self.with_joiner = a.phases_p3
        self.gens = []
        for i in range(a.senders):
            start = i * n if a.disjoint else 0
            lp = LP_BASE if a.disjoint else LP_BASE + i
            self.gens.append({"name": f"gen-{i}", "ctr": f"{PREFIX}-gen-{i}", "ip": NET_PREFIX + str(GEN_BASE + i),
                              "start": start, "count": n, "lp": lp})
        self.sinks = [{"name": f"sink-{i}", "ctr": f"{PREFIX}-sink-{i}", "ip": NET_PREFIX + str(SINK_BASE + i)}
                      for i in range(a.sinks)]
        self.joiner = {"name": "sink-join", "ctr": f"{PREFIX}-sink-join", "ip": NET_PREFIX + str(SINK_BASE + a.sinks)}
        self.final_lp = LP_BASE if a.disjoint else LP_BASE + a.senders - 1
        self.limits = self.compute_limits()
        self.timeout = a.phase_timeout or (120 + self.space * self.paths / 20000
                                           + (self.space * 20 / a.read_bps if a.read_bps else 0))

    # -- sizing -------------------------------------------------------------

    def compute_limits(self) -> dict:
        a = self.a
        n, p = self.space, self.paths
        receivers = a.sinks + (1 if self.with_joiner else 0) + (a.senders if a.senders_are_clients else 0)
        # Rough upper estimates; pass explicit sizes for comparable runs.
        dut = a.dut_mem or round_mib(512 * MIB + n * 1000 + n * max(0, p - 1) * 120 + n * receivers * 16)
        gen = a.gen_mem or round_mib(96 * MIB + a.prefixes * 24)
        sink = a.sink_mem or round_mib(96 * MIB + n * 4)
        ctl = a.ctl_mem or round_mib(128 * MIB + (n * p * LISTPATH_B_PER_PATH if self.listpath() else 0))
        lim = {"dut": dut, "ctl": ctl, "gen_each": gen, "sink_each": sink,
               "containers": {"dut": 1, "ctl": 1, "gen": a.senders, "sink": a.sinks + (1 if self.with_joiner else 0)}}
        lim["total"] = dut + ctl + gen * a.senders + sink * lim["containers"]["sink"]
        return lim

    def listpath(self) -> bool:
        lp = self.a.listpath
        return lp == "on" or (lp == "auto" and self.a.phases_p5
                              and self.space * self.paths <= LISTPATH_AUTO_MAX_PATHS)

    # -- preflight ------------------------------------------------------------

    def preflight(self) -> None:
        """Refuses (nothing created) unless the VM is quiet and the run fits.

        Quiet: no running container that this run did not create, except
        names matching an explicit --allow-running GLOB (long-lived services
        on the host). Builders, e2e projects and lab or scale runs of other
        sessions all add CPU noise, so they all count.
        """
        cs = containers()
        globs = self.a.allow_running or []
        foreign = foreign_running(cs, self.run_id)
        busy = [n for n in foreign if not allowed(n, globs)]
        if busy:
            # The names go to the operator's terminal; the bundle gets them
            # only with --record-host-names (SEC-005).
            why = ("wait for them to finish, or pass --allow-running GLOB for long-lived ones that are not lab, "
                   "build or test runs. This tool never stops or removes them")
            listed = f"containers this run did not create are running ({', '.join(busy)}); {why}"
            raise Refuse(listed, None if self.a.record_host_names else
                         f"{len(busy)} container(s) this run did not create are running (names not recorded; "
                         f"they were on stderr, or use --record-host-names); {why}")
        if ctr("network", "exists", NET, check=False).returncode == 0:
            owner = ctr("network", "inspect", NET, "--format", f'{{{{index .Labels "{LABEL}"}}}}',
                        check=False).stdout.strip() or "unknown"
            raise Refuse(f"network {NET} exists (scale run {owner}: still running, or kept with --keep; "
                         f"`scale.py down --run-id {owner}` removes it once that run is over)")
        facts = vm_facts()
        avail = facts.get("MemAvailable", 0)
        need = self.limits["total"] + GIB
        self.env["vm_start"] = {k: v for k, v in facts.items() if k != "raw"}
        self.env["vm_start_raw"] = facts["raw"]
        self.env["others_start"] = others_record(cs, self.run_id, globs, self.a.record_host_names)
        self.env["memory_precheck"] = {"limits": self.limits, "need_with_headroom": need, "mem_available": avail,
                                       "fits": need <= avail}
        if need > avail:
            raise Refuse(f"memory pre-check: container limits {fmt_mib(self.limits['total'])} MiB + 1024 MiB "
                         f"headroom = {fmt_mib(need)} MiB > VM MemAvailable {fmt_mib(avail)} MiB "
                         f"(dut {fmt_mib(self.limits['dut'])}, ctl {fmt_mib(self.limits['ctl'])}, "
                         f"{self.a.senders} x gen {fmt_mib(self.limits['gen_each'])}, "
                         f"{self.limits['containers']['sink']} x sink {fmt_mib(self.limits['sink_each'])})")
        log(f"memory pre-check: {fmt_mib(need)} MiB needed (limits + 1 GiB) <= {fmt_mib(avail)} MiB available")

    # -- config -----------------------------------------------------------------

    def dut_config(self) -> str:
        fam = "ipv4-unicast" if self.a.family == "v4" else "l3vpn-ipv4-unicast"
        lines = ["# Generated by tests/scale/scale.py. Generators are iBGP non-clients,",
                 "# sinks are iBGP route-reflector clients (RFC 4456).",
                 "global:", "  config:", f"    as: {ASN}", f'    router-id: "{DUT_IP}"']
        if self.a.rib_shards:
            lines.append(f"    rib-shards: {self.a.rib_shards}")
        lines.append("neighbors:")
        peers = [(g["ip"], self.a.senders_are_clients) for g in self.gens]
        peers += [(s["ip"], True) for s in self.sinks]
        if self.with_joiner:
            peers.append((self.joiner["ip"], True))
        for ip, client in peers:
            lines += ["  - config:", f'      neighbor-address: "{ip}"', f"      peer-as: {ASN}",
                      "    transport:", "      config:", "        passive-mode: true"]
            if client:
                lines += ["    route-reflector:", "      config:", "        route-reflector-client: true",
                          f'        route-reflector-cluster-id: "{DUT_IP}"']
            lines += ["    afi-safis:", "      - config:", f"          afi-safi-name: {fam}"]
        return "\n".join(lines) + "\n"

    # -- containers ---------------------------------------------------------------

    def common(self, name: str, ip: str, mem: int, pids: int) -> list[str]:
        return ["run", "-d", "--name", name, "--hostname", name.removeprefix(PREFIX + "-"),
                "--label", f"{LABEL}={self.run_id}", "--network", NET, "--ip", ip,
                "--memory", str(mem), "--memory-swap", str(mem), "--pids-limit", str(pids),
                "--security-opt", "no-new-privileges", "--sysctl", "net.ipv4.ip_forward=0"]

    def up(self, images: dict) -> None:
        self.created = True
        ctr("network", "create", "--internal", "--label", f"{LABEL}={self.run_id}", "--subnet", SUBNET,
            "--gateway", GATEWAY, NET)
        cfg = self.dut_config()
        save(self.out / "config" / "rustybgp.yaml", cfg)
        dut = self.common(f"{PREFIX}-dut", DUT_IP, self.limits["dut"], 2048)
        # rustybgpd parses peer input as nobody, with no capabilities; port
        # 179 is unprivileged only inside the DUT's own network namespace.
        dut += ["--user", "65534:65534", "--sysctl", "net.ipv4.ip_unprivileged_port_start=179",
                "--cap-drop", "ALL", "--read-only",
                "--tmpfs", "/tmp:rw,size=16m,mode=1777", "-e", f"SCALE_CONFIG={cfg}", "-e", "RUST_LOG=info"]
        if self.a.malloc_conf:
            dut += ["-e", f"_RJEM_MALLOC_CONF={self.a.malloc_conf}"]
        ctr(*dut, images["dut"])
        tools = ["--cap-drop", "ALL", "--read-only", "--user", "nobody", images["gen"]]
        ctr(*self.common(f"{PREFIX}-ctl", CTL_IP, self.limits["ctl"], 256), *tools)
        for g in self.gens:
            ctr(*self.common(g["ctr"], g["ip"], self.limits["gen_each"], 64), *tools)
        for s in self.sinks + ([self.joiner] if self.with_joiner else []):
            ctr(*self.common(s["ctr"], s["ip"], self.limits["sink_each"], 64), *tools)
        log(f"network {NET} and {2 + len(self.gens) + len(self.sinks) + int(self.with_joiner)} containers up")

    def dut_alive(self) -> dict:
        j = jload(ctr("inspect", f"{PREFIX}-dut", "--format", "json", check=False).stdout)
        c = j[0] if isinstance(j, list) and j and isinstance(j[0], dict) else {}
        st = c.get("State") or {}
        return {"running": st.get("Running"), "oom_killed": st.get("OOMKilled"), "exit_code": st.get("ExitCode"),
                "status": st.get("Status"), "id": c.get("Id")}

    def dut_stopped(self, alive: dict, tag: str) -> str:
        """Records why the DUT stopped (once) and flags it; returns the flag."""
        if self.dut_exit is None:
            oom_kill = max((s.get("cg_events_oom_kill") or 0 for s in self.snaps), default=0)
            self.dut_exit = dut_exit_reason(alive, oom_kill, kernel_oom_lines(alive.get("id"),
                                                                              self.t_created - 120))
            self.dut_exit["seen_at"] = tag
        what = "OOM-killed" if self.dut_exit["verdict"] == "oom" else "exited"
        flag = f"DUT not running at {self.dut_exit['seen_at']}: {what}: {self.dut_exit['reason']}"
        if flag not in self.flags:
            self.flags.append(flag)
        return flag

    def dut_logs(self) -> list[str]:
        # One merged stream: env_logger writes to stderr, so its order holds.
        p = subprocess.run([CTR, "logs", f"{PREFIX}-dut"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           text=True, timeout=120)
        return (p.stdout or "").splitlines()

    def wait_dut_ready(self) -> list[str]:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            lines = self.dut_logs()
            if any("RIB shards:" in ln for ln in lines):
                return lines
            alive = self.dut_alive()
            if not alive.get("running"):
                raise RuntimeError(f"{self.dut_stopped(alive, 'start')}:\n" + "\n".join(lines[-30:]))
            time.sleep(0.5)
        raise RuntimeError("DUT did not log its RIB shard line within 30 s")

    def dexec(self, script: str, *args: str, timeout: float = 60) -> subprocess.CompletedProcess:
        return ctr("exec", f"{PREFIX}-dut", "sh", "-c", script, "sh", *args, check=False, timeout=timeout)

    def snap(self, tag: str) -> dict:
        alive = self.dut_alive()
        p = self.dexec(SNAP_SH, *SNAP_FILES)
        s = parse_snapshot(p.stdout or "")
        s.update(tag=tag, seq=len(self.snaps), host_time=time.time(), dut=alive)
        save(self.out / "snapshots" / f"{len(self.snaps):02d}-{tag}.txt", p.stdout or p.stderr)
        if self.lock_enabled:
            if not self.log_marks or self.log_marks[-1][0] != tag:
                self.log_marks.append((tag, len(self.dut_logs())))
        if s.get("cg_events_oom_kill"):
            if not any("oom_kill" in f for f in self.flags):
                self.flags.append(f"DUT cgroup oom_kill={s['cg_events_oom_kill']} at {tag}")
        self.snaps.append(s)
        if not alive.get("running"):
            raise RuntimeError(self.dut_stopped(alive, tag))
        return s

    def reset_hwm(self, tag: str) -> str:
        """Reset VmHWM before a phase so the phase peak is measurable."""
        p = self.dexec("echo 5 > /proc/1/clear_refs")
        how = "clear_refs" if p.returncode == 0 else "unavailable"
        if how == "unavailable":
            note = f"VmHWM reset refused ({(p.stderr or '').strip()[:120]}); phase peaks are monotonic"
            if note not in self.notes:
                self.notes.append(note)
        return how

    def quiesce(self, timeout: float) -> float | None:
        """Boot time at which the DUT went quiet (<= 5% of one CPU for 1 s)."""
        try:
            p = self.dexec(QUIESCE_SH, timeout=timeout + 10)
            return float((p.stdout or "").split()[0])
        except subprocess.TimeoutExpired:
            self.flags.append(f"DUT still busy after {timeout:.0f} s")
            return None
        except (IndexError, ValueError):
            return None

    def flush_lock_stats(self) -> None:
        if self.lock_enabled:
            time.sleep(1.5)  # the reporter logs once a second

    # -- processes ----------------------------------------------------------------

    def start_gen(self, g: dict) -> Proc:
        a = self.a
        argv = ["gen", "--target", DUT_IP, "--bgp-id", g["ip"], "--nexthop", g["ip"], "--family", a.family,
                "--space", str(self.space), "--v4-plen", str(a.v4_plen), "--start", str(g["start"]),
                "--count", str(g["count"]), "--local-pref", str(g["lp"]), "--per-update", str(a.per_update),
                "--withdraw-label", a.vpn_withdraw_label]
        pr = Proc(g["name"], g["ctr"], argv, self.out / "events")
        self.procs[g["name"]] = pr
        return pr

    def start_sink(self, s: dict, expect_lp: int) -> Proc:
        a = self.a
        argv = ["sink", "--target", DUT_IP, "--bgp-id", s["ip"], "--family", a.family, "--space", str(self.space),
                "--v4-plen", str(a.v4_plen), "--expect-lp", str(expect_lp)]
        if a.read_bps:
            argv += ["--read-bps", str(a.read_bps), "--rcvbuf", str(a.sink_rcvbuf)]
        pr = Proc(s["name"], s["ctr"], argv, self.out / "events")
        self.procs[s["name"]] = pr
        return pr

    def ctl_run(self, sub: str, *args: str, timeout: float = 600) -> list[dict]:
        p = ctr("exec", f"{PREFIX}-ctl", "python3", "-I", "-B", "/opt/scale/scalegen.py", sub, *args,
                check=False, timeout=timeout)
        evs = [j for j in (jload(ln) for ln in (p.stdout or "").splitlines()) if isinstance(j, dict)]
        if p.returncode != 0 and not evs:
            evs = [{"event": "error", "rc": p.returncode, "stderr": (p.stderr or "")[-2000:]}]
        return evs

    # -- phases ---------------------------------------------------------------------

    def phase(self, name: str, before: dict, after: dict, t0: float | None, t1: float | None,
              prefixes: int, paths: int, **extra) -> dict:
        r: dict = {"snap_before": before.get("seq"), "snap_after": after.get("seq")}
        r["t_start"], r["t_end"] = t0, t1
        if t0 is not None and t1 is not None:
            r["wall_s"] = round(t1 - t0, 4)
        if "cpu_ticks" in before and "cpu_ticks" in after:
            cpu = (after["cpu_ticks"] - before["cpu_ticks"]) / USER_HZ
            r["dut_cpu_s"] = round(cpu, 3)
            if prefixes:
                r["dut_cpu_us_per_prefix"] = round(cpu * 1e6 / prefixes, 4)
            if paths:
                r["dut_cpu_us_per_path"] = round(cpu * 1e6 / paths, 4)
        if "cg_cpu_usage_usec" in before and "cg_cpu_usage_usec" in after:
            r["cgroup_cpu_s"] = round((after["cg_cpu_usage_usec"] - before["cg_cpu_usage_usec"]) / 1e6, 4)
        for k in ("VmRSS", "VmHWM", "RssAnon", "smaps_Pss", "cg_memory_current", "cg_memory_peak", "cg_stat_anon"):
            if k in after:
                r[f"{k}_after"] = after[k]
            if k in before:
                r[f"{k}_before"] = before[k]
        if "VmRSS" in after and "VmRSS" in before:
            r["rss_delta"] = after["VmRSS"] - before["VmRSS"]
        if "VmHWM" in after and "VmRSS" in before:
            r["hwm_over_start"] = after["VmHWM"] - before["VmRSS"]
            if extra.get("hwm_reset") == "clear_refs" and r["hwm_over_start"] <= 0:
                # Retained jemalloc pages took the whole transient (all or
                # nothing per run): not a transient of 0; keep it out of medians.
                r["transient_absorbed"] = True
                self.notes.append(f"{name}: transient absorbed (hwm_over_start {fmt_mib(r['hwm_over_start'])} "
                                  f"MiB <= 0); not a phase transient, left out of `aggregate` medians")
        r.update(extra)
        self.phases[name] = r
        log(f"{name}: " + ", ".join(f"{k}={r[k]}" for k in ("wall_s", "dut_cpu_s", "dut_cpu_us_per_prefix")
                                    if k in r) + f", VmRSS {fmt_mib(after.get('VmRSS'))} MiB")
        return r

    def sink_ratio(self, start: dict | None, end: dict | None) -> float | None:
        if not start or not end or end.get("boot") is None or start.get("boot") is None:
            return None
        wall = end["boot"] - start["boot"]
        return round((end["cpu"] - start["cpu"]) / wall, 3) if wall > 0 else None

    def wait_sinks(self, procs: list[Proc], event: str, since: dict[str, int], starts: dict[str, dict],
                   phase: str) -> tuple[float | None, dict]:
        """Waits for `event` from every sink; returns (latest boot, per-sink info)."""
        info = {}
        latest = None
        for pr in procs:
            ev = pr.wait(event, since[pr.name], self.timeout)
            ratio = self.sink_ratio(starts.get(pr.name), ev if ok_event(ev, event) else None)
            info[pr.name] = {"event": ev.get("event") if ev else "timeout", "boot": ev.get("boot") if ev else None,
                             "cpu_over_wall": ratio, "receiver_bound": bool(ratio is not None and ratio >= 0.8)}
            if not ok_event(ev, event):
                self.flags.append(f"{phase}: {pr.name} did not report {event} ({ev})")
                continue
            if info[pr.name]["receiver_bound"]:
                # Plan §8: the wall time of this phase is not used.
                self.notes.append(f"{phase}: {pr.name} receiver_bound (sink CPU {ratio:.0%} of wall)")
            latest = ev["boot"] if latest is None else max(latest, ev["boot"])
        return latest, info

    def statuses(self, procs: list[Proc]) -> tuple[dict[str, int], dict[str, dict]]:
        since, starts = {}, {}
        for pr in procs:
            starts[pr.name] = pr.request("status", "status") or {}
            since[pr.name] = pr.mark()
        return since, starts

    def run_phases(self) -> None:
        a = self.a
        sinks = [self.procs[s["name"]] for s in self.sinks]
        gens = [self.procs[g["name"]] for g in self.gens]
        n, paths = self.space, self.paths
        # P0 idle
        time.sleep(a.idle)
        p0 = self.snap("P0")
        self.phases["P0"] = {"snap_after": p0["seq"], "VmRSS": p0.get("VmRSS"),
                             "cg_memory_current": p0.get("cg_memory_current")}

        # P1 load
        poll = None
        if a.poll_dut:
            want = n * paths
            peers = ",".join(g["ip"] for g in self.gens)
            poll = Proc("poll", f"{PREFIX}-ctl", ["poll", "--interval", "0.5", "--want", str(want), "--peers", peers,
                                                  "--", "gobgp", "-u", DUT_IP, "neighbor", "-j"], self.out / "events")
            self.procs["poll"] = poll
        if a.mode == "casea-seq":
            prev = self.snap("P1-before")
            first = prev
            t_first = t_last = None
            for i, (g, pr) in enumerate(zip(self.gens, gens)):
                for s in sinks:
                    s.request(f"expect {g['lp']}", "expect")
                since, starts = self.statuses(sinks)
                gi = pr.mark()
                pr.send("announce")
                st = pr.wait("announce_start", gi, 60)
                t0 = st.get("boot") if ok_event(st, "announce_start") else None
                t_first = t_first if t_first is not None else t0
                t1, info = self.wait_sinks(sinks, "converged", since, starts, f"P1 sender {i}")
                quiet = self.quiesce(self.timeout)
                self.flush_lock_stats()
                after = self.snap(f"P1-s{i + 1}")
                step = self.phase(f"P1.s{i + 1}", prev, after, t0, t1, n, n, sinks=info, dut_quiet_at=quiet,
                                  sender=g["name"], local_pref=g["lp"])
                self.steps.append(step)
                prev = after
                t_last = t1 if t1 is not None else t_last
            # The first-to-last span includes the driver's quiesce waits and
            # snapshots between senders, so the load time is the sum of steps.
            walls = [st.get("wall_s") for st in self.steps]
            p1 = self.phase("P1", first, prev, None, None, n, n * paths, steps=len(self.steps),
                            span_first_to_last_s=round(t_last - t_first, 4) if t_first and t_last else None)
            if all(w is not None for w in walls):
                p1["wall_s"] = round(sum(walls), 4)
        else:
            since, starts = self.statuses(sinks)
            gi = {pr.name: pr.mark() for pr in gens}
            before = self.snap("P1-before")
            for pr in gens:
                pr.send("announce")
            st = [pr.wait("announce_start", gi[pr.name], 60) for pr in gens]
            t0s = [e["boot"] for e in st if ok_event(e, "announce_start")]
            t0 = min(t0s) if t0s else None
            t1, info = self.wait_sinks(sinks, "converged", since, starts, "P1")
            sent = [pr.wait("announce_sent", gi[pr.name], self.timeout) for pr in gens]
            quiet = self.quiesce(self.timeout)
            self.flush_lock_stats()
            after = self.snap("P1")
            gen_send = [round(e["boot"] - t0, 4) for e in sent if ok_event(e, "announce_sent") and t0]
            self.phase("P1", before, after, t0, t1, n, n * paths, sinks=info, gen_send_s=gen_send,
                       dut_quiet_at=quiet, dut_busy_s=round(quiet - t0, 2) if quiet and t0 else None)
        if poll:
            r = poll.wait("reached", 0, 5)
            t0 = self.phases["P1"].get("t_start")
            if ok_event(r, "reached") and t0 is not None:
                # Resolution: one poll interval (0.5 s) plus one gobgp call.
                self.phases["P1"]["dut_ingest_s"] = round(r["start"] - t0, 3)
            else:
                self.notes.append(f"--poll-dut: accepted count never reached {n * paths} ({r})")
            poll.stop("stop")

        # P2 settle; generators build their withdraws meanwhile.
        wi = {pr.name: pr.mark() for pr in gens}
        if a.teardown == "withdraw":
            for pr in gens:
                pr.send("prepare-withdraw")
        time.sleep(a.settle)
        p2 = self.snap("P2")
        self.phases["P2"] = {"snap_after": p2["seq"], "VmRSS": p2.get("VmRSS"), "VmHWM": p2.get("VmHWM"),
                             "cg_memory_current": p2.get("cg_memory_current"),
                             "cg_memory_peak": p2.get("cg_memory_peak"),
                             "cg_stat_anon": p2.get("cg_stat_anon")}

        # P3 a new sink joins: initial dump.
        receivers = list(sinks)
        if self.with_joiner:
            hwm = self.reset_hwm("P3")
            before = self.snap("P3-before")
            j = self.start_sink(self.joiner, self.final_lp)
            est = j.wait("established", 0, 90)
            if ok_event(est, "established"):
                t1, info = self.wait_sinks([j], "converged", {j.name: 0}, {j.name: est}, "P3")
                quiet = self.quiesce(self.timeout)
                self.flush_lock_stats()
                after = self.snap("P3")
                self.phase("P3", before, after, est["boot"], t1, n, n, sinks=info, hwm_reset=hwm, dut_quiet_at=quiet)
                receivers.append(j)
            else:
                self.flags.append(f"P3: joiner did not establish ({est})")

        # P4 ROUTE-REFRESH from sink 0 (RFC 2918 §4).
        if a.phases_p4:
            hwm = self.reset_hwm("P4")
            before = self.snap("P4-before")
            s0 = sinks[0]
            i0 = s0.mark()
            rs = s0.request("refresh", "refresh_sent")
            if ok_event(rs, "refresh_sent"):
                t1, info = self.wait_sinks([s0], "covered", {s0.name: i0}, {s0.name: rs}, "P4")
                quiet = self.quiesce(self.timeout)
                self.flush_lock_stats()
                after = self.snap("P4")
                self.phase("P4", before, after, rs["boot"], t1, n, n, sinks=info, hwm_reset=hwm, dut_quiet_at=quiet)
            else:
                self.flags.append(f"P4: refresh not sent ({rs})")

        # P5 GetTable x3 (and ListPath).
        if a.phases_p5:
            hwm = self.reset_hwm("P5")
            before = self.snap("P5-before")
            gt = self.ctl_run("time", "--repeat", str(a.gettable_repeat), "--label", "gettable", "--",
                              "gobgp", "-u", DUT_IP, "global", "rib", "summary", "-a", self.fam_cli,
                              timeout=self.timeout)
            self.ctl["gettable"] = gt
            lp_evs = []
            if self.listpath():
                lp_evs = self.ctl_run("time", "--repeat", "1", "--label", "listpath", "--head", "512", "--",
                                      "gobgp", "-u", DUT_IP, "global", "rib", "-a", self.fam_cli, "-j",
                                      timeout=self.timeout)
                self.ctl["listpath"] = lp_evs
            self.flush_lock_stats()
            after = self.snap("P5")
            gt_s, gt_fail = timed_results(gt, "GetTable", self.limits["ctl"])
            lp_s, lp_fail = timed_results(lp_evs, "ListPath", self.limits["ctl"]) if self.listpath() else ([], [])
            self.flags += [f"P5: {f}" for f in gt_fail + lp_fail]
            self.phase("P5", before, after, None, None, 0, 0, hwm_reset=hwm, gettable_s=gt_s,
                       gettable_ok=not gt_fail and bool(gt_s),
                       gettable_summary=next((e.get("stdout_head") for e in gt if e.get("event") == "timed"), None),
                       listpath_s=lp_s, listpath_ok=not lp_fail if self.listpath() else None,
                       listpath_failed=lp_fail,
                       listpath_bytes=[e.get("stdout_bytes") for e in lp_evs if e.get("event") == "timed"],
                       listpath_rc=[e.get("rc") for e in lp_evs if e.get("event") == "timed"])

        # P6 withdraw (or close the sender sessions).
        if a.teardown == "withdraw":
            for pr in gens:
                r = pr.wait("withdraw_ready", wi[pr.name], self.timeout)
                if not ok_event(r, "withdraw_ready"):
                    self.flags.append(f"P6: {pr.name} withdraw not ready ({r})")
        hwm = self.reset_hwm("P6")
        since, starts = self.statuses(receivers)
        gi = {pr.name: pr.mark() for pr in gens}
        before = self.snap("P6-before")
        start_ev = "withdraw_start" if a.teardown == "withdraw" else "closing"
        for pr in gens:
            pr.send("withdraw" if a.teardown == "withdraw" else "close")
        st = [pr.wait(start_ev, gi[pr.name], 60) for pr in gens]
        t0s = [e["boot"] for e in st if ok_event(e, start_ev)]
        t0 = min(t0s) if t0s else None
        t1, info = self.wait_sinks(receivers, "empty", since, starts, "P6")
        quiet = self.quiesce(self.timeout)
        self.flush_lock_stats()
        after = self.snap("P6")
        self.phase("P6", before, after, t0, t1, n, n * paths, sinks=info, teardown=a.teardown, hwm_reset=hwm,
                   dut_quiet_at=quiet)

        # P7 settle after withdraw (hashbrown does not shrink).
        time.sleep(a.settle)
        p7 = self.snap("P7")
        self.phases["P7"] = {"snap_after": p7["seq"], "VmRSS": p7.get("VmRSS"),
                             "cg_memory_current": p7.get("cg_memory_current"), "cg_stat_anon": p7.get("cg_stat_anon")}

    # -- whole run -------------------------------------------------------------------

    def start_peers(self) -> None:
        a = self.a
        gens = []
        for i, g in enumerate(self.gens):
            if i:
                time.sleep(EXEC_STAGGER_S)  # one ssh handshake at a time (MaxStartups)
            gens.append(self.start_gen(g))
        build_to = 60 + a.prefixes / 100_000
        for pr in gens:
            b = pr.wait("built", 0, build_to)
            if not ok_event(b, "built"):
                raise RuntimeError(f"{pr.name} did not build its UPDATEs: {pr.failure(b)}")
            e = pr.wait("established", 0, 90)
            if not ok_event(e, "established"):
                raise RuntimeError(f"{pr.name} did not establish: {pr.failure(e)}")
        first_lp = self.gens[0]["lp"] if a.mode == "casea-seq" else self.final_lp
        sinks = []
        for i, s in enumerate(self.sinks):
            if i:
                time.sleep(EXEC_STAGGER_S)
            sinks.append(self.start_sink(s, first_lp))
        for pr in sinks:
            e = pr.wait("established", 0, 90)
            if not ok_event(e, "established"):
                raise RuntimeError(f"{pr.name} did not establish: {pr.failure(e)}")
        log(f"{len(gens)} generators and {len(sinks)} sinks Established")

    def record_env(self, images: dict, binary: Path, build_rec: dict | None) -> None:
        e = self.env
        e["driver"] = {f: sha256_file(HERE / f) for f in ("scale.py", "scalegen.py", "Dockerfile.dut",
                                                            "Dockerfile.gen", "README.md") if (HERE / f).is_file()}
        e["driver_git"] = {"commit": git(REPO, "rev-parse", "HEAD"),
                           "tests_scale_status": git(REPO, "status", "--porcelain", "--", "tests/scale").splitlines()}
        e["binary"] = {"path": str(binary), "sha256": images["binary_sha256"], "build": build_rec}
        e["images"] = images
        e["base_images"] = {"Dockerfile.dut": re.findall(r"^ARG \w+_IMAGE=(\S+)$",
                                                         (HERE / "Dockerfile.dut").read_text(), re.M),
                            "Dockerfile.gen": re.findall(r"^ARG \w+_IMAGE=(\S+)$",
                                                         (HERE / "Dockerfile.gen").read_text(), re.M)}
        e["runtime"] = {"name": CTR, "version": ctr("version", "--format", "json", check=False).stdout.strip()[:4000]}
        e["host"] = {"platform": platform.platform(), "python": platform.python_version()}
        e["args"] = vars(self.a)
        e["shape"] = {"family": self.a.family, "prefixes_per_sender": self.a.prefixes, "prefix_space": self.space,
                      "paths_per_prefix": self.paths, "senders": self.a.senders, "sinks": self.a.sinks,
                      "joiner": self.with_joiner, "mode": self.a.mode, "disjoint": self.a.disjoint,
                      "senders_are_clients": self.a.senders_are_clients, "per_update": self.a.per_update,
                      "v4_plen": self.a.v4_plen, "rib_shards_config": self.a.rib_shards,
                      "malloc_conf": self.a.malloc_conf, "teardown": self.a.teardown,
                      "vpn_withdraw_label": self.vpn_withdraw_label()}

    def vpn_withdraw_label(self) -> str | None:
        """The VPN withdraw label form, when the run sends VPN withdraws."""
        if self.a.family != "vpnv4" or self.a.teardown != "withdraw":
            return None
        return self.a.vpn_withdraw_label

    def dut_facts(self, lines: list[str]) -> None:
        e = self.env
        e["rib_shards_line"] = next((ln for ln in lines if "RIB shards:" in ln), None)
        e["hello_line"] = next((ln for ln in lines if "Hello, RustyBGPd" in ln), None)
        e["lock_stats_line"] = next((ln for ln in lines if "shard-lock-stats enabled" in ln), None)
        self.lock_enabled = bool(e["lock_stats_line"])
        e["jemalloc_conf_messages"] = [ln for ln in lines if "<jemalloc>" in ln][:10]
        v = ctr("exec", f"{PREFIX}-dut", "/usr/local/bin/rustybgpd", "--version", check=False)
        e["rustybgpd_version"] = (v.stdout or v.stderr).strip()
        sh_ = ctr("exec", f"{PREFIX}-dut", "sha256sum", "/usr/local/bin/rustybgpd", check=False).stdout.split()
        e["binary_sha256_in_image"] = sh_[0] if sh_ else None
        if e["binary_sha256_in_image"] != e["binary"]["sha256"]:
            self.flags.append("binary sha256 in the DUT image differs from the host binary")

    def derive(self) -> dict:
        ph = self.phases
        d: dict = {}
        n, paths = self.space, self.paths
        p0, p2, p7 = ph.get("P0", {}), ph.get("P2", {}), ph.get("P7", {})
        if p0.get("VmRSS") and p2.get("VmRSS"):
            delta = p2["VmRSS"] - p0["VmRSS"]
            d["rss_loaded_minus_idle"] = delta
            d["rss_bytes_per_prefix"] = round(delta / n, 1)
            d["rss_bytes_per_path"] = round(delta / (n * paths), 1)
        p0s = self.snaps[p0["snap_after"]] if "snap_after" in p0 else {}
        if p0s.get("cg_stat_anon") and p2.get("cg_stat_anon"):
            d["cgroup_anon_bytes_per_prefix"] = round((p2["cg_stat_anon"] - p0s["cg_stat_anon"]) / n, 1)
        d["rss_idle"], d["rss_loaded"], d["rss_after_withdraw"] = p0.get("VmRSS"), p2.get("VmRSS"), p7.get("VmRSS")
        d["vmhwm_load"] = p2.get("VmHWM")
        d["cgroup_peak_run"] = max((s.get("cg_memory_peak") or 0 for s in self.snaps
                                    if isinstance(s.get("cg_memory_peak"), int)), default=None)
        for name, key in (("P1", "load"), ("P3", "initial_dump"), ("P4", "route_refresh"), ("P6", "withdraw")):
            r = ph.get(name, {})
            d[f"{key}_s"] = r.get("wall_s")
            d[f"{key}_dut_cpu_s"] = r.get("dut_cpu_s")
            d[f"{key}_dut_cpu_us_per_prefix"] = r.get("dut_cpu_us_per_prefix")
            d[f"{key}_dut_cpu_us_per_path"] = r.get("dut_cpu_us_per_path")
            d[f"{key}_receiver_bound"] = any(v.get("receiver_bound") for v in (r.get("sinks") or {}).values())
            if name in ("P3", "P4", "P6"):
                d[f"{key}_hwm_over_start"] = r.get("hwm_over_start")
                d[f"{key}_transient_absorbed"] = bool(r.get("transient_absorbed"))
        g = [x for x in ph.get("P5", {}).get("gettable_s") or [] if x is not None]
        d["gettable_s"] = g
        d["gettable_median_s"] = round(statistics.median(g), 4) if g else None
        d["listpath_s"] = ph.get("P5", {}).get("listpath_s")
        return d

    def finish(self, started: float, error: str | None, tb: str | None = None) -> int:
        sinks_final = {}
        for name, pr in self.procs.items():
            c = pr.last("closed")
            if c and name.startswith("sink"):
                sinks_final[name] = {k: c.get(k) for k in ("present", "parse_errors", "unknown_nlri", "lp_other",
                                                           "updates", "nlri_ann", "nlri_wd", "eor", "error_samples",
                                                           "unknown_samples", "rx_types")}
                if c.get("parse_errors") or c.get("unknown_nlri"):
                    self.flags.append(f"{name}: parse_errors={c.get('parse_errors')} "
                                      f"unknown_nlri={c.get('unknown_nlri')} (see events/{name}.jsonl)")
            for ev in pr.events:
                if ev.get("event") in Proc.FATAL:
                    self.flags.append(f"{name}: {ev.get('event')} {json.dumps(ev)[:200]}")
        lock = None
        log_path = self.out / "dut.log"
        if log_path.is_file() and self.lock_enabled:
            lines = log_path.read_text().splitlines()
            marks = list(self.log_marks)
            lock = lock_phases(lines, marks)
            save(self.out / "lock-stats.json", lock)
        results = {"schema": SCHEMA, "run_id": self.run_id, "started": started, "finished": time.time(),
                   "ok": error is None and not self.flags,
                   "error": error, "traceback": tb, "flags": self.flags, "notes": self.notes,
                   "not_quiet": len(self.not_quiet), "dut_exit": self.dut_exit, "shape": self.env.get("shape"),
                   "limits": self.limits, "phases": self.phases, "steps": self.steps, "derived": self.derive(),
                   "sinks": sinks_final,
                   "lock_stats_enabled": self.lock_enabled, "ctl": self.ctl,
                   "binary_sha256": self.env.get("binary", {}).get("sha256")}
        if self.a.record_host_names:
            results["not_quiet_names"] = self.not_quiet
        save(self.out / "results.json", results)
        save(self.out / "snapshots.json", self.snaps)
        save(self.out / "env.json", self.env)
        save(self.out / "summary.md", self.summary(results))
        files = sorted(p for p in self.out.rglob("*") if p.is_file() and p.name != "manifest.json")
        b = self.env.get("binary", {})
        src = (b.get("build") or {}).get("source") or {}
        save(self.out / "manifest.json", {
            "schema": SCHEMA, "run_id": self.run_id,
            "binary": {"sha256": b.get("sha256"), "sha256_in_image": self.env.get("binary_sha256_in_image"),
                       "features": (b.get("build") or {}).get("features"),
                       "source_commit": src.get("commit"), "source_tree": src.get("commit_tree"),
                       "source_content_sha256": src.get("content_sha256"), "source_dirty_files": src.get("dirty_files"),
                       "source_mode": src.get("mode"),
                       "build_record": "env.json: binary.build" if b.get("build")
                       else "none (binary passed without a build record)"},
            "driver": self.env.get("driver"),
            # RFC 8277 §2.4 label field of the VPN withdraws (README "VPNv4 withdraws").
            "vpn_withdraw_label": self.vpn_withdraw_label(),
            "shape": self.env.get("shape"),
            "files": {str(p.relative_to(self.out)): sha256_file(p) for p in files}})
        log(f"bundle {self.out} ({'ok' if results['ok'] else 'NOT ok'}; {len(self.flags)} flag(s))")
        return 0 if results["ok"] else 1

    def summary(self, r: dict) -> str:
        sh_ = r.get("shape") or {}
        d = r.get("derived") or {}
        b = self.env.get("binary", {})
        src = (b.get("build") or {}).get("source") or {}
        md = [f"# Scale run {self.run_id}", "",
              f"- Shape: {sh_.get('family')} {sh_.get('prefix_space')} prefixes x "
              f"{sh_.get('paths_per_prefix')} path(s), "
              f"{sh_.get('senders')} sender(s), {sh_.get('sinks')} sink(s), mode {sh_.get('mode')}, "
              f"teardown {sh_.get('teardown')}"
              + (f" (VPN withdraw label: {sh_['vpn_withdraw_label']})" if sh_.get("vpn_withdraw_label") else ""),
              f"- Binary: `{b.get('sha256')}` features {(b.get('build') or {}).get('features')} from "
              f"{src.get('mode')} `{src.get('commit')}` (dirty files: {len(src.get('dirty_files') or [])})",
              f"- {self.env.get('rib_shards_line') or 'RIB shards line not found'}",
              f"- Lock stats: {'enabled' if self.lock_enabled else 'off'}; result ok: **{r['ok']}**", ""]
        md += ["| Phase | wall s | DUT CPU s | CPU us/prefix | CPU us/path | VmRSS after MiB | VmHWM after MiB "
               "| cgroup peak MiB | receiver bound |", "|---|---|---|---|---|---|---|---|---|"]
        for name in sorted(self.phases, key=lambda x: (x[:2], x)):
            p = self.phases[name]
            rb = any(v.get("receiver_bound") for v in (p.get("sinks") or {}).values())
            md.append(f"| {name} | {p.get('wall_s', '-')} | {p.get('dut_cpu_s', '-')} | "
                      f"{p.get('dut_cpu_us_per_prefix', '-')} | {p.get('dut_cpu_us_per_path', '-')} | "
                      f"{fmt_mib(p.get('VmRSS_after', p.get('VmRSS')))} | "
                      f"{fmt_mib(p.get('VmHWM_after', p.get('VmHWM')))} | "
                      f"{fmt_mib(p.get('cg_memory_peak_after', p.get('cg_memory_peak')))} | {'yes' if rb else ''} |")
        md += ["", "Derived:", ""]
        md += [f"- {k}: {v}" for k, v in d.items()]
        if r.get("error"):
            md += ["", f"Error: {r['error']}"]
        if r.get("flags"):
            md += ["", "Flags (run not ok):", ""] + [f"- {f}" for f in r["flags"]]
        if r.get("notes"):
            md += ["", "Notes:", ""] + [f"- {f}" for f in r["notes"]]
        if r.get("not_quiet"):
            md += ["", f"Not quiet: {r['not_quiet']} container(s) not allowed by --allow-running ran during the "
                   "run; compare timings with care."]
            if r.get("not_quiet_names"):
                md += [""] + [f"- {f}" for f in r["not_quiet_names"]]
        return "\n".join(md) + "\n"


def valid_run_id(run_id) -> bool:
    return isinstance(run_id, str) and RUN_ID_RE.fullmatch(run_id) is not None


def remove_labelled(flt: str) -> list[str]:
    """Removes the containers, then the networks, matching the label filter
    `flt`. Never touches anything without the label."""
    removed = []
    ids = ctr("ps", "-a", "-q", "--filter", flt, check=False).stdout.split()
    if ids:
        ctr("rm", "-f", "-t", "0", *ids, check=False, timeout=120)
        removed += ids
    for net in ctr("network", "ls", "--filter", flt, "--format", "{{.Name}}", check=False).stdout.split():
        # No -f: it would also remove containers someone attached by hand,
        # which do not carry the label.
        p = ctr("network", "rm", net, check=False)
        if p.returncode == 0:
            removed.append(net)
            continue
        users = ctr("ps", "-a", "--filter", f"network={net}", "--format", "{{.Names}}", check=False).stdout.split()
        log(f"network {net} left in place: in use by {', '.join(users) or 'unknown containers'} "
            f"({(p.stderr or '').strip()[:200]}). This tool removes only containers with its label")
    return removed


def teardown(run_id: str) -> list[str]:
    """Removes the containers and networks of one run."""
    if not valid_run_id(run_id):
        raise ValueError(f"not a run id: {run_id!r}")
    return remove_labelled(f"label={LABEL}={run_id}")


def teardown_all() -> list[str]:
    """Removes the containers and networks of every run (`down --all` only)."""
    return remove_labelled(f"label={LABEL}")


def resolve_binary(a: argparse.Namespace, run_id: str) -> tuple[Path, dict | None]:
    if a.binary:
        b = Path(a.binary).resolve()
        if not b.is_file():
            raise SystemExit(f"scale: no binary at {b}")
        side = b.with_name(b.name + ".build.json")
        rec = jload(side.read_text()) if side.is_file() else None
        if rec and rec.get("binary_sha256") != sha256_file(b):
            log(f"warning: {side} does not match {b}; ignoring it")
            rec = None
        if rec and "compiled_workspace_crates" not in rec:
            log(f"warning: {side} is from an earlier driver; workspace crates in {b} may come from another tree")
        return b, rec
    return build(a, run_id)


def cmd_run(a: argparse.Namespace) -> int:
    if not 1 <= a.senders <= MAX_GENS:
        raise SystemExit(f"scale: --senders must be 1..{MAX_GENS}")
    if not 1 <= a.sinks <= MAX_SINKS:
        raise SystemExit(f"scale: --sinks must be 1..{MAX_SINKS}")
    if a.prefixes <= 0:
        raise SystemExit("scale: --prefixes must be positive")
    if a.mode == "casea-seq" and a.disjoint:
        raise SystemExit("scale: casea-seq needs the senders to share prefixes (no --disjoint)")
    if a.mode == "caseb" and a.senders > 2 and not a.disjoint:
        log("note: caseb with more than 2 senders sharing prefixes is a Case A shape")
    if a.malloc_conf and not re.fullmatch(r"[a-z_]+:[A-Za-z0-9_.-]+(,[a-z_]+:[A-Za-z0-9_.-]+)*", a.malloc_conf):
        raise SystemExit("scale: --malloc-conf must look like key:value[,key:value]")
    space = a.prefixes * a.senders if a.disjoint else a.prefixes
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(HERE))
    try:
        import scalegen  # validate the prefix layout before building anything
        scalegen.Layout(a.family, space, a.v4_plen)
    except ValueError as e:
        raise SystemExit(f"scale: {e}")
    finally:
        sys.path.pop(0)
    run = Run(a)
    started = time.time()

    def on_signal(signum, _frame):
        raise KeyboardInterrupt(f"signal {signum}")

    # The handlers are in place before anything is created (the build
    # container included), so SIGTERM/SIGHUP always reach the cleanup below.
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, on_signal)
    error = tb = None
    try:
        # Refuse before a build that takes minutes and 4 GiB.
        run.preflight()
        binary, build_rec = resolve_binary(a, run.run_id)
        images = ensure_images(binary)
        run.record_env(images, binary, build_rec)
        if not a.binary:
            run.preflight()  # the VM may have changed during the build
        run.up(images)
        lines = run.wait_dut_ready()
        run.dut_facts(lines)
        run.start_peers()
        run.run_phases()
    except Refuse as e:
        if not run.created:
            log(f"refused: {e}")
            save(run.out / "refused.json", {"reason": e.stored, "env": run.env})
            return 3
        log(f"refused: {e}")
        error = f"Refuse: {e.stored}"
    except KeyboardInterrupt as e:
        error = f"interrupted ({e})"
        log(error)
    except (RuntimeError, subprocess.TimeoutExpired, OSError) as e:
        error = f"{type(e).__name__}: {e}"
        log(f"error: {error}")
    except (Exception, SystemExit) as e:  # noqa: BLE001 - the bundle must still be written
        error = f"unexpected {type(e).__name__}: {e}"
        tb = traceback.format_exc()
        log(f"error: {error}")
    finally:
        # A second signal must not cut the cleanup short.
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            signal.signal(sig, signal.SIG_IGN)
        for pr in list(run.procs.values()):
            try:
                pr.stop("close")
            except (OSError, ValueError):
                pass
        if run.created:
            try:
                lines = run.dut_logs()
                save(run.out / "dut.log", "\n".join(lines) + "\n")
                run.env["dut_final_state"] = run.dut_alive()
                if run.env["dut_final_state"].get("running") is False:
                    run.dut_stopped(run.env["dut_final_state"], "end")
                vm = vm_facts()
                run.env["vm_end"] = {k: v for k, v in vm.items() if k != "raw"}
                cs = containers()
                run.env["others_end"] = others_record(cs, run.run_id, a.allow_running or [], a.record_host_names)
                run.not_quiet = [n for n in foreign_running(cs, run.run_id) if not allowed(n, a.allow_running or [])]
                if run.not_quiet:
                    log(f"not quiet: {', '.join(run.not_quiet)} ran during the run")
            except (RuntimeError, subprocess.TimeoutExpired, OSError, Refuse) as e:
                log(f"collect failed: {e}")
            if a.keep:
                log(f"--keep: leaving run {run.run_id} up; remove with `scale.py down --run-id {run.run_id}`")
            else:
                teardown(run.run_id)
    try:
        return run.finish(started, error, tb)
    except Exception as e:  # noqa: BLE001 - last resort: still leave a results.json
        save(run.out / "results.json", {"schema": SCHEMA, "run_id": run.run_id, "started": started,
                                        "finished": time.time(), "ok": False,
                                        "error": f"{error}; writing the bundle failed: {type(e).__name__}: {e}",
                                        "traceback": (tb or "") + traceback.format_exc(), "flags": run.flags})
        log(f"bundle {run.out} incomplete: {type(e).__name__}: {e}")
        return 1


def cmd_down(a: argparse.Namespace) -> int:
    """Removes the objects of the given runs, or of every run with --all.

    Without either it only lists them: another session's scale run or build
    may be in progress, and its objects are not leftovers.
    """
    if a.all:
        removed = teardown_all()
        log(f"--all: removed {len(removed)} container(s)/network(s) labelled {LABEL}")
        return 0
    if a.run_id is not None:
        # An empty or mistyped id must not widen the filter to every run.
        bad = [rid for rid in a.run_id if not valid_run_id(rid)]
        if bad:
            log(f"refused: {', '.join(repr(r) for r in bad)} is not a run id this tool makes "
                f"(YYYYMMDDTHHMMSSZ-PID or build-YYYYMMDDTHHMMSSZ-PID); nothing removed. `down` with no "
                f"option lists the run ids, `down --all` removes every run")
            return 2
        n = 0
        for rid in a.run_id:
            removed = teardown(rid)
            log(f"run {rid}: removed {len(removed)} container(s)/network(s)")
            n += len(removed)
        return 0
    runs = labelled()
    print(json.dumps(runs, indent=2))
    log(f"{len(runs)} run(s) have labelled objects; nothing removed. Remove one with `down --run-id ID` "
        f"once it is over (check that it is not another session's run in progress), or all with `down --all`")
    return 2 if runs else 0


# No runtime can be here: /dev/null is not a directory, so exec fails (ENOTDIR).
NO_RUNTIME = os.devnull + "/scale-selftest-no-container-runtime"


@contextlib.contextmanager
def no_runtime():
    """SEC-007: while a selftest runs, CTR names a path that cannot exist.

    The selftests swap in a fake `ctr`, but a later change that calls
    `sh([CTR, ...])` or `subprocess.run([CTR, ...])` directly would bypass
    it, and `down`'s code would then remove real labelled runs on a shared
    VM. With CTR pointing nowhere, such a call raises OSError instead.
    """
    global CTR
    real = CTR
    CTR = NO_RUNTIME
    try:
        yield
    finally:
        CTR = real


def cmd_selftest(_a: argparse.Namespace) -> int:
    rc = sh([sys.executable, "-I", "-B", str(HERE / "scalegen.py"), "selftest"], check=False, capture=False).returncode
    if rc:
        return rc
    with no_runtime():
        driver_selftest()
    print(json.dumps({"event": "driver_selftest", "ok": True}))
    return 0


def driver_selftest() -> None:
    # A call that bypasses the fake runtime cannot reach a real one.
    assert CTR == NO_RUNTIME, CTR
    try:
        sh([CTR, "ps"], check=False)
        raise AssertionError(f"{CTR} ran")
    except OSError:
        pass
    # Driver-side parsers.
    snap = parse_snapshot("==> /proc/uptime\n12.50 3.0\n==> /proc/1/stat\n1 (rustybgpd) S 0 1 1 0 -1 4194560 "
                          "10 0 0 0 250 50 0 0 20 0 9 0 1 0 0\n==> /proc/1/status\nVmRSS:\t  2048 kB\n"
                          "VmHWM:\t  4096 kB\nThreads:\t9\n==> /sys/fs/cgroup/memory.peak\n123\n"
                          "==> /sys/fs/cgroup/memory.stat\nanon 77\nfile 5\n")
    assert snap["boot"] == 12.5 and snap["cpu_ticks"] == 300 and snap["VmRSS"] == 2 * MIB, snap
    assert snap["VmHWM"] == 4 * MIB and snap["cg_memory_peak"] == 123 and snap["cg_stat_anon"] == 77, snap
    lines = ["shard-lock-stats enabled: ... floor(log2(ns)) = 10 + i (clamped to 10..=34)",
             'x shard-lock-stats {"site":"a.rs:1:1","shard":0,"n":5,"held":5,"hold_sum_ns":50,"hold_max_ns":20,'
             '"hold_hist":[5,0],"wait_sum_ns":0,"wait_max_ns":0,"wait_hist":[5,0]}',
             'x shard-lock-stats {"site":"a.rs:1:1","shard":0,"n":9,"held":8,"hold_sum_ns":80,"hold_max_ns":20,'
             '"hold_hist":[8,0],"wait_sum_ns":0,"wait_max_ns":0,"wait_hist":[9,0]}',
             'x shard-lock-stats {"site":"a.rs:1:1","shard":0,"n":9,"held":9,"hold_sum_ns":5000,'
             '"hold_max_ns":4920,"hold_hist":[8,0,1],"wait_sum_ns":0,"wait_max_ns":0,"wait_hist":[9,0]}']
    lk = lock_phases(lines, [("P0", 0), ("P1", 2), ("P2", 3), ("P3", 4)])
    ph = lk["phases"]
    p01, p12, p23 = ph["P0..P1"]["a.rs:1:1"], ph["P1..P2"]["a.rs:1:1"], ph["P2..P3"]["a.rs:1:1"]
    assert p01["n"] == 5 and p01["held"] == 5 and p01["hold_max_ns"] == 20, p01
    assert p12["n"] == 4 and p12["held"] == 3 and p12["hold_hist"] == [3, 0], p12
    # The hold still in progress at P2 is reported in P2..P3, with no new acquisition.
    assert p23["n"] == 0 and p23["held"] == 1 and p23["hold_max_ns"] == 4920, p23
    assert parse_size("512m") == 512 * MIB and parse_size("1.5g") == int(1.5 * GIB)
    # Busy check: every running container not labelled with this run id is
    # foreign (another scale run's too); only --allow-running globs pass.
    cs = [{"name": "svc-db", "state": "running", "labels": {}},
          {"name": "great_lamarr", "state": "running", "labels": {}},
          {"name": f"{PREFIX}-dut", "state": "running", "labels": {LABEL: "other-run"}},
          {"name": f"{PREFIX}-gen-0", "state": "running", "labels": {LABEL: "me"}},
          {"name": "old", "state": "exited", "labels": {}}]
    foreign = foreign_running(cs, "me")
    assert foreign == ["great_lamarr", f"{PREFIX}-dut", "svc-db"], foreign
    assert [n for n in foreign if not allowed(n, ["svc-*"])] == ["great_lamarr", f"{PREFIX}-dut"]
    assert [n for n in foreign if not allowed(n, [])] == foreign
    assert not allowed(f"{PREFIX}-dut", ["svc-*", "great_*"])
    selftest_build()
    selftest_build_run()
    selftest_down()
    selftest_tooling()


def selftest_build() -> None:
    """The build cleans every workspace member first, and a reused crate fails it."""
    def fails(fn, *args) -> str:
        try:
            fn(*args)
        except SystemExit as e:
            return str(e)
        raise AssertionError(f"{fn.__name__}{args!r} passed")

    with tempfile.TemporaryDirectory(prefix="rbgp-scale-") as tmp:
        ws = Path(tmp)

        def manifest(d: str, text: str) -> None:
            (ws / d).mkdir(parents=True, exist_ok=True)
            (ws / d / "Cargo.toml").write_text(text)

        manifest(".", '[package]\nname = "root"\n'
                      '[workspace]\nmembers = ["one", "crates/*"]\nexclude = ["crates/no"]\n')
        for d, n in (("one", "first"), ("crates/a", "a-x"), ("crates/b", "b_y"), ("crates/no", "no")):
            manifest(d, f'[package]\nname = "{n}"\n')
        (ws / "crates" / "notes").mkdir()  # matches the glob, is not a crate
        got = workspace_members(ws)
        assert got == {"root": ".", "first": "one", "a-x": "crates/a", "b_y": "crates/b"}, got
        for bad in ("a; true", "$(true)", "-x", ""):
            manifest("one", f'[package]\nname = "{bad}"\n')
            assert "bad package name" in fails(workspace_members, ws), bad
        for bad in ("[workspace]\nmembers = []\n", '[workspace]\nmembers = ["gone"]\n', "not toml"):
            manifest(".", bad)
            fails(workspace_members, ws)

    members = workspace_members(REPO)
    assert members.get("rustybgpd") == "daemon", members
    # Every member directory in the repository, found without workspace_members.
    assert set(members.values()) == {p.parent.name for p in REPO.glob("*/Cargo.toml")}, members
    cmds = [shlex.split(c) for c in build_script("some-target", "--features rustybgpd/f", list(members)).split(";")]
    cargo = [c for c in cmds if c[:1] == ["cargo"] and c[1] != "-V"]
    assert [c[1] for c in cargo] == ["clean", "build"], cargo
    clean, comp = cargo
    assert sorted(clean[i + 1] for i, w in enumerate(clean) if w == "-p") == sorted(members), clean
    for c in cargo:  # the clean must hit the directory the build uses
        assert "--release" in c and c[c.index("--target") + 1] == "some-target", c
    assert "--message-format=json-render-diagnostics" in comp and "rustybgpd/f" in comp, comp
    locked = next(i for i, c in enumerate(cmds) if "flock" in c)
    assert locked < cmds.index(clean) < cmds.index(comp) < next(i for i, c in enumerate(cmds) if c[:1] == ["cp"]), cmds

    def art(path: str, fresh, kind: str = "lib") -> str:
        return json.dumps({"reason": "compiler-artifact", "manifest_path": f"{path}/Cargo.toml",
                           "target": {"kind": [kind]}, "fresh": fresh})

    # A third-party crate stays cached, also under a member's name.
    ok = [art("/root/.cargo/registry/src/x/rustybgpd-1.0.0", True), "a line that is not JSON",
          json.dumps({"reason": "build-script-executed"}), json.dumps({"reason": "build-finished", "success": True})]
    ok += [art(f"/src/{d}", False) for d in members.values()] + [art("/src/daemon", False, "bin")]
    assert check_compiled(ok, members) == sorted(members)
    for d, kind in (("table", "lib"), ("daemon", "bin"), ("api", "custom-build"), ("unlisted", "lib")):
        for fresh in (True, None):
            msg = fails(check_compiled, ok + [art(f"/src/{d}", fresh, kind)], members)
            assert {v: k for k, v in members.items()}.get(d, d) in msg.split(": ", 2)[2], msg
    assert "rustybgpd" in fails(check_compiled, [ln for ln in ok if "/src/daemon/" not in ln], members)
    fails(check_compiled, ok + ['{"reason": "compiler-art'], members)


def selftest_build_run() -> None:
    """build() itself, with a fake container: a failed check leaves the previous binary and record."""
    global ctr, rust_target, mem_guard, ensure_builder, export_commit
    assert CTR == NO_RUNTIME, f"selftest_build_run needs no_runtime(), CTR is {CTR!r}"
    real = ctr, rust_target, mem_guard, ensure_builder, export_commit
    env = dict(os.environ)
    runs = 0
    reuse, edit = "", None  # what the next fake build does

    with tempfile.TemporaryDirectory(prefix="rbgp-scale-") as tmp:
        ws, out = Path(tmp).resolve() / "ws", Path(tmp).resolve() / "out"

        def fake(*args: str, **_kw) -> subprocess.CompletedProcess:
            nonlocal runs
            if args[0] == "run":
                runs += 1
                assert f"{ws}:/src:ro" in args and f"{out}:/out" in args, args
                (out / "toolchain.txt").write_text("rustc\n")
                (out / "rustybgpd.new").write_text(f"binary {runs}")
                (out / "cargo-messages.jsonl").write_text("".join(
                    json.dumps({"reason": "compiler-artifact", "manifest_path": f"/src/{d}/Cargo.toml",
                                "fresh": d == reuse}) + "\n" for d in ("daemon", "table")))
                if edit:
                    edit.write_text("edited during the build\n")
            else:
                assert args[:2] == ("image", "inspect"), args
            return subprocess.CompletedProcess(args, 0, "id\n", "")

        def run_build(**kw) -> dict:
            a = {"builder_image": "builder@sha256:0", "features": "", "from_commit": None, "cargo_lock": None,
                 "src": str(ws), "build_out": str(out), "build_mem": GIB, "registry_volume": "reg", "lto": "thin",
                 "jobs": 1}
            return build(argparse.Namespace(**(a | kw)), "build-test")[1]

        def tree() -> None:
            for f, text in (("Cargo.toml", '[workspace]\nmembers = ["daemon", "table"]\n'), ("Cargo.lock", "lock\n"),
                            (".gitignore", "Cargo.lock\n"), ("daemon/Cargo.toml", '[package]\nname = "rustybgpd"\n'),
                            ("table/Cargo.toml", '[package]\nname = "t"\n'), ("table/lib.rs", "original\n")):
                save(ws / f, text)

        try:
            # A git hook's GIT_DIR or the user's git config must not reach the temporary repository.
            for k in [k for k in os.environ if k.startswith("GIT_")]:
                del os.environ[k]
            os.environ.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
            ctr = fake
            rust_target = lambda: "some-target"
            mem_guard = lambda _need, _what: {}
            ensure_builder = lambda _target, _ref: "builder"
            export_commit = lambda _rev, _lock: (ws, {"mode": "commit", "commit": "c" * 40, "dirty_files": []})
            tree()
            sh(["git", "init", "-q", str(ws)])
            with contextlib.redirect_stderr(io.StringIO()) as err:
                rec = run_build()
                binary, side = out / "rustybgpd", out / "rustybgpd.build.json"
                assert json.loads(side.read_text()) == rec and rec["binary_sha256"] == sha256_file(binary), rec
                assert rec["compiled_workspace_crates"] == ["rustybgpd", "t"], rec
                assert rec["workspace_crates_not_built"] == [] and not (out / "rustybgpd.new").exists(), rec
                assert run_build(from_commit="c")["source"]["mode"] == "commit"
                before = binary.read_bytes(), side.read_bytes()
                for reuse, edit, commit, want in (("table", None, None, "reused workspace crates"),
                                                  ("", ws / "table/lib.rs", None, "changed during the build"),
                                                  ("", ws / "Cargo.lock", None, "changed during the build"),
                                                  ("", ws / "Cargo.lock", "c", "changed during the build")):
                    tree()
                    n = runs
                    try:
                        run_build(from_commit=commit)
                        raise AssertionError(f"build passed: {want}, {edit}")
                    except SystemExit as e:
                        assert want in str(e), e
                    assert runs == n + 1 and not (out / "rustybgpd.new").exists(), (want, edit)
                    assert (binary.read_bytes(), side.read_bytes()) == before, (want, edit)
                # `run --binary` warns about a record from before the check.
                a = argparse.Namespace(binary=str(binary))
                assert resolve_binary(a, "")[1] and "earlier driver" not in err.getvalue(), err.getvalue()
                save(side, {k: v for k, v in rec.items() if k != "compiled_workspace_crates"}
                     | {"binary_sha256": sha256_file(binary)})
                assert resolve_binary(a, "")[1] and "earlier driver" in err.getvalue(), err.getvalue()
        finally:
            ctr, rust_target, mem_guard, ensure_builder, export_commit = real
            os.environ.clear()
            os.environ.update(env)


def selftest_down() -> None:
    """`down`/teardown never widen to every run, and never force a network.

    The removal code runs for real against a fake `ctr`, with CTR pointing
    nowhere (`no_runtime`) in case a call bypasses the fake.
    """
    global ctr
    assert CTR == NO_RUNTIME, f"selftest_down needs no_runtime(), CTR is {CTR!r}"
    calls: list[tuple] = []

    def fake(*args: str, **_kw) -> subprocess.CompletedProcess:
        calls.append(args)
        out, rc, err = "", 0, ""
        if args[:3] == ("ps", "-a", "-q"):
            out = "c1 c2"
        elif args[:2] == ("network", "ls"):
            out = NET
        elif args[:2] == ("network", "rm"):
            rc, err = 2, "network is being used"
        elif args[:2] == ("ps", "-a"):
            out = "hand-attached"
        return subprocess.CompletedProcess(args, rc, out, err)

    rid = "20261210T180316Z-4242"
    real = ctr
    ctr = fake
    try:
        for good in (rid, "build-" + rid):
            assert valid_run_id(good), good
        for bad in ("", " ", "\t", rid + " ", " " + rid, "x" + rid, "build-", "*", None, "2026121T180316Z-1"):
            assert not valid_run_id(bad), bad
            try:
                teardown(bad)
                raise AssertionError(f"teardown({bad!r}) ran")
            except ValueError:
                pass
        for ids in ([""], ["   "], [rid, ""], ["not-a-run"]):
            assert cmd_down(argparse.Namespace(all=False, run_id=ids)) == 2, ids
        assert calls == [], calls
        removed = teardown(rid)
        # The network is in use by a container without the label: left alone.
        assert removed == ["c1", "c2"], removed
        assert ("network", "rm", NET) in calls and not any(c[:2] == ("network", "rm") and "-f" in c
                                                           for c in calls), calls
        flts = [c[c.index("--filter") + 1] for c in calls if "--filter" in c]
        assert sorted(set(flts)) == [f"label={LABEL}={rid}", f"network={NET}"], flts
        calls.clear()
        assert cmd_down(argparse.Namespace(all=False, run_id=[rid, "build-" + rid])) == 0
        assert all(f"label={LABEL}={rid}" in c or f"label={LABEL}=build-{rid}" in c
                   for c in calls if c[:3] == ("ps", "-a", "-q")), calls
        calls.clear()
        teardown_all()
        assert calls[0] == ("ps", "-a", "-q", "--filter", f"label={LABEL}"), calls
    finally:
        ctr = real


def selftest_tooling() -> None:
    """ListPath failures, DUT exit reasons, ssh failures, absorbed transients."""
    # A ListPath client OOM-killed in the ctl container is a failure, not a time.
    ok = {"event": "timed", "rc": 0, "wall_s": 1.5}
    killed = {"event": "timed", "rc": -9, "wall_s": 3.21, "stdout_bytes": 0, "stderr_tail": ""}
    t, f = timed_results([ok, killed], "ListPath", 2304 * MIB)
    assert t == [1.5, None] and len(f) == 1 and "SIGKILL" in f[0] and "2304.0 MiB" in f[0], (t, f)
    t, f = timed_results([{"event": "error", "rc": 137, "stderr": "OCI runtime: killed"}], "ListPath", GIB)
    assert t == [] and "SIGKILL" in f[0], (t, f)
    assert timed_results([], "GetTable", GIB) == ([], ["GetTable: no result from the ctl container"])
    assert timed_results([ok, ok], "GetTable", GIB) == ([1.5, 1.5], [])
    # DUT exit: 137 with OOMKilled=False is an OOM kill; so is a kernel-log line.
    none = ("journalctl -k", [])
    r = dut_exit_reason({"oom_killed": False, "exit_code": 137}, 0, none)
    assert r["verdict"] == "oom" and "137" in r["reason"] and "OOMKilled=False" in r["reason"], r
    line = ("2026-12-10T20:38:41-06:00 localhost kernel: oom-kill:constraint=CONSTRAINT_MEMCG,"
            "oom_memcg=/user.slice/libpod-abc123.scope,task=rustybgpd")
    r = dut_exit_reason({"oom_killed": False, "exit_code": 9}, 0, ("journalctl -k", [line]))
    assert r["verdict"] == "oom" and "memcg oom-kill" in r["reason"] and r["kernel_log_lines"] == [line], r
    r = dut_exit_reason({"oom_killed": True, "exit_code": 137}, 1, none)
    assert r["verdict"] == "oom" and "OOMKilled=True" in r["reason"] and "oom_kill=1" in r["reason"], r
    r = dut_exit_reason({"oom_killed": False, "exit_code": 1}, 0, none)
    assert r["verdict"] == "exited" and r["reason"].startswith("exit code 1"), r
    # A dropped ssh handshake is named.
    assert "MaxStartups" in ssh_hint("Error: ssh: handshake failed: EOF")
    assert ssh_hint("Error: no such container") == "" and ssh_hint(None) == ""
    # Transients <= 0 are absorbed: out of the median, counted; failed runs out.
    runs = [{"ok": True, "run_id": "a", "shape": {"s": 1},
             "derived": {"initial_dump_hwm_over_start": 290 * MIB, "load_s": 6.0}},
            {"ok": True, "run_id": "b", "shape": {"s": 1},
             "derived": {"initial_dump_hwm_over_start": -400 * KIB, "load_s": 6.2}},
            {"ok": True, "run_id": "c", "shape": {"s": 1},
             "derived": {"initial_dump_hwm_over_start": 270 * MIB, "load_s": 6.4}},
            {"ok": False, "run_id": "d", "flags": ["DUT not running at P4: OOM-killed"], "shape": {"s": 1},
             "derived": {"initial_dump_hwm_over_start": 1, "load_s": 99.0}}]
    agg = aggregate(runs)
    m = agg["metrics"]["initial_dump_hwm_over_start"]
    assert m["absorbed"] == 1 and m["n"] == 2 and m["median"] == 280 * MIB, m
    assert agg["metrics"]["load_s"]["median"] == 6.2 and agg["metrics"]["load_s"]["n"] == 3
    assert agg["left_out"] == {"d": "DUT not running at P4: OOM-killed"} and not agg["mixed_shapes"], agg
    selftest_aggregate_input()
    selftest_host_data()


def selftest_aggregate_input() -> None:
    """SEC-008: bundles are checked before use, and cells cannot break the table."""
    good = {"ok": True, "run_id": "a", "derived": {"load_s": 6.0}}
    check_result(good, "x")
    check_result({"ok": False, "run_id": "z", "error": "boom"}, "x")  # a last-resort results.json
    bad = [[1], {"ok": True, "derived": [1]}, {"ok": True}, {"ok": "yes", "derived": {}},
           {"ok": True, "derived": {"x": float("nan")}}, {"ok": True, "derived": {"x": float("inf")}},
           {"ok": True, "derived": {"x": -float("inf")}}, {"ok": True, "derived": {"x": 10 ** 400}},
           {"ok": False, "flags": "not a list", "derived": {}}]
    for r in bad:
        try:
            check_result(r, "x")
            raise AssertionError(f"accepted {r!r}")
        except ValueError:
            pass
        try:
            aggregate([good, r])
            raise AssertionError(f"aggregate accepted {r!r}")
        except ValueError:
            pass
    for text in ('{"ok": true, "derived": {"x": NaN}}', '{"derived": {"x": Infinity}}', '[-Infinity]', "{"):
        try:
            json_strict(text)
            raise AssertionError(f"json_strict accepted {text!r}")
        except ValueError:
            pass
    assert json_strict('{"x": 1.5e3}') == {"x": 1500.0}
    # Finite values whose median or spread overflow a float.
    try:
        aggregate([{"ok": True, "derived": {"x": 1.7e308}}, {"ok": True, "derived": {"x": 1.7e308}}])
        raise AssertionError("an overflowing median was accepted")
    except ValueError:
        pass
    assert aggregate([{"ok": True, "derived": {"x": 1e-300}}, {"ok": True, "derived": {"x": 1e308}},
                      {"ok": True, "derived": {"x": 1e-300}}])["metrics"]["x"]["spread_pct"] is None
    assert md_cell("x|y\nz") == "x\\|y z" and md_cell("a\\|b") == "a\\\\\\|b" and md_cell("l1\r\nl2") == "l1 l2"
    agg = aggregate([{"ok": True, "run_id": "r|1", "derived": {"x|y\nz": 1.0}},
                     {"ok": False, "run_id": "r\n2", "flags": ["P4 | broke\n| injected | row |"], "derived": {}}])
    md = aggregate_markdown(agg).splitlines()
    rows = [ln for ln in md if ln.startswith("| ") and not ln.startswith("| ---")]
    assert len(rows) == 2 and rows[1].startswith("| x\\|y z | 1 |"), md
    # Every table row has exactly the header's 8 unescaped pipes.
    assert all(len(re.findall(r"(?<!\\)\|", ln)) == 8 for ln in rows), md
    assert "- left out r 2: P4 \\| broke \\| injected \\| row \\|" in md, md
    assert json.dumps(agg, allow_nan=False)


def selftest_host_data() -> None:
    """SEC-005: bundles keep no host name, uid or other workload's name by default."""
    global ctr
    raw = ("2026-12-10T20:38:41-06:00 lab-host.example kernel: oom-kill:constraint=CONSTRAINT_MEMCG,"
           "nodemask=(null),cpuset=user.slice,mems_allowed=0,oom_memcg=/user.slice/user-1000.slice/"
           "user@1000.service/user.slice/libpod-abc123.scope,task_memcg=/user.slice/user-1000.slice/"
           "user@1000.service/user.slice/libpod-abc123.scope/container,task=rustybgpd,pid=4242,uid=100999")
    clean = scrub_kernel_line(raw)
    assert clean.startswith("2026-12-10T20:38:41-06:00 kernel: oom-kill:constraint=CONSTRAINT_MEMCG,"), clean
    assert "lab-host" not in clean and "1000" not in clean and "100999" not in clean, clean
    assert "user-N.slice/user@N.service" in clean and "libpod-abc123.scope" in clean and "uid=N" in clean, clean
    assert "pid=4242" in clean and "task=rustybgpd" in clean, clean
    stats = [{"name": "svc-db", "mem_usage": "23.13MB / 8.29GB", "cpu_percent": "0.01%",
              "cpu_time": "42.26827s"},
             {"name": "great_lamarr", "mem_usage": "815.8MB / 8.29GB", "cpu_percent": "0.25%",
              "cpu_time": "12m20.462454s"},
             {"name": "odd", "mem_usage": "?", "cpu_percent": "1%", "cpu_time": "1h2ms"}]
    cs = [{"name": "svc-db", "state": "running", "labels": {}},
          {"name": "great_lamarr", "state": "running", "labels": {}},
          {"name": "odd", "state": "running", "labels": {LABEL: "other-run"}},
          {"name": "stopped-secret", "state": "exited", "labels": {}},
          {"name": f"{PREFIX}-dut", "state": "running", "labels": {LABEL: "me"}}]
    kernel_out = raw + "\n" + raw.replace("abc123", "zzz999") + "\n"

    def fake(*args: str, **_kw) -> subprocess.CompletedProcess:
        out = ""
        if args[0] == "stats":
            out = json.dumps(stats)
        elif args[0] == "ps":
            out = json.dumps([{"Names": [c["name"]], "State": c["state"], "Labels": c["labels"]} for c in cs])
        elif args[0] == "info":
            out = "true"
        elif args[:2] == ("machine", "ssh"):
            out = kernel_out
        return subprocess.CompletedProcess(args, 0, out, "")

    real = ctr
    ctr = fake
    try:
        src, lines = kernel_oom_lines("abc123", 0)
        assert src == "journalctl -k via podman machine ssh" and lines == [clean], (src, lines)
        rec = others_record(cs, "me", ["svc-*"], names=False)
        text = json.dumps(rec)
        for n in ("svc-db", "great_lamarr", "odd", "stopped-secret", "svc-*"):
            assert n not in text, (n, text)
        assert (rec["not_ours"], rec["running"], rec["running_allowed"], rec["running_other_scale_runs"]) == \
            (4, 3, 1, 1), rec
        tot = rec["running_usage_total"]
        assert tot["containers"] == 3 and tot["mem_bytes"] == 23_130_000 + 815_800_000, tot
        assert tot["cpu_percent"] == 1.26 and tot["cpu_time_s"] == round(42.26827 + 740.462454 + 3600.002, 3), tot
        assert tot["unparsed"] == 1 and rec["names_recorded"] is False, tot
        named = others_record(cs, "me", ["svc-*"], names=True)
        assert named["names"] == ["great_lamarr", "odd", "stopped-secret", "svc-db"], named
        assert named["running_names"] == ["great_lamarr", "odd", "svc-db"] and len(named["running_usage"]) == 3
        # A busy refusal names the containers on stderr, not in refused.json.
        for names in (False, True):
            stub = argparse.Namespace(a=argparse.Namespace(allow_running=["svc-*"], record_host_names=names),
                                      run_id="me")
            try:
                Run.preflight(stub)
                raise AssertionError("preflight did not refuse")
            except Refuse as e:
                assert "great_lamarr" in str(e) and "odd" in str(e), str(e)
                assert ("great_lamarr" in e.stored) is names and ("odd" in e.stored) is names, e.stored
                assert names or e.stored.startswith("2 container(s) this run did not create"), e.stored
    finally:
        ctr = real
    assert parse_go_duration("1m") == 60 and parse_go_duration("1.5ms") == 0.0015
    assert parse_go_duration("") is None and parse_go_duration("5 s") is None and parse_go_duration(None) is None
    assert parse_human_size("1.5kB") == 1500 and parse_human_size("2MiB") == 2 << 20
    assert parse_human_size("12 XB") is None and parse_pct("x%") is None
    assert Refuse("a").stored == "a" and Refuse("a (n1)", "b").stored == "b"
    # summary.md: a count by default, names only if results.json has them.
    stub = argparse.Namespace(run_id="me", env={}, lock_enabled=False, phases={})
    md = Run.summary(stub, {"ok": True, "not_quiet": 2})
    assert "Not quiet: 2 container(s)" in md and "\n- great_lamarr" not in md, md
    md = Run.summary(stub, {"ok": True, "not_quiet": 2, "not_quiet_names": ["great_lamarr", "odd"]})
    assert "\n- great_lamarr\n- odd\n" in md, md


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    def build_args(sp: argparse.ArgumentParser) -> None:
        g = sp.add_argument_group("build")
        g.add_argument("--features", default="", help="comma-separated rustybgpd features, e.g. shard-lock-stats")
        g.add_argument("--src", help="source work tree to build as is (default: this repository)")
        g.add_argument("--from-commit", help="build a clean `git archive` export of this commit instead")
        g.add_argument("--cargo-lock", help="Cargo.lock for --from-commit (default: the work tree's)")
        g.add_argument("--build-out", help="output directory (default: target/scale-build/<src>-<features>)")
        g.add_argument("--builder-image", help="pinned builder image ref@sha256 (default per target)")
        g.add_argument("--registry-volume", default=f"{PREFIX}-cargo-registry")
        g.add_argument("--lto", default=os.environ.get("SCALE_LTO", "thin"), choices=("thin", "fat", "off", "false"))
        g.add_argument("--jobs", type=int, default=4)
        g.add_argument("--build-mem", type=parse_size, default=parse_size("4g"), help="builder memory limit")

    b = sub.add_parser("build", help="build rustybgpd and its build record")
    build_args(b)

    r = sub.add_parser("run", help="run one measurement", formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    r.add_argument("--binary", help="prebuilt static rustybgpd (its .build.json sidecar is used if present)")
    build_args(r)
    r.add_argument("--prefixes", type=int, required=True, help="prefixes per sender")
    r.add_argument("--family", choices=("v4", "vpnv4"), default="v4")
    r.add_argument("--senders", type=int, default=1, help="generators (paths per prefix unless --disjoint)")
    r.add_argument("--sinks", type=int, default=1, help="RR-client receivers present from the start")
    r.add_argument("--mode", choices=("caseb", "casea-seq", "casea-par"), default="caseb",
                   help="casea-seq announces one sender at a time with a snapshot after each")
    r.add_argument("--disjoint", action="store_true", help="each sender announces its own prefixes")
    r.add_argument("--senders-are-clients", action="store_true", help="senders are RR clients too")
    r.add_argument("--per-update", type=int, default=0, help="max prefixes per UPDATE (0: pack)")
    r.add_argument("--v4-plen", type=int, default=32, help="IPv4 prefix length inside 10.0.0.0/8")
    r.add_argument("--rib-shards", type=int, default=0, help="global.config.rib-shards (0: daemon default)")
    r.add_argument("--malloc-conf", default="", help="_RJEM_MALLOC_CONF for the DUT, e.g. "
                   "dirty_decay_ms:0,muzzy_decay_ms:0")
    r.add_argument("--teardown", choices=("withdraw", "close"), default="withdraw")
    r.add_argument("--vpn-withdraw-label", choices=("announced", "compat"), default="announced",
                   help="label field of VPNv4 withdraws: the announced label, or 0x800000 (RFC 8277 §2.4; "
                        "rustybgpd resets the session on it, see README 'VPNv4 withdraws')")
    r.add_argument("--no-p3", dest="phases_p3", action="store_false", help="skip the joining sink")
    r.add_argument("--no-p4", dest="phases_p4", action="store_false", help="skip ROUTE-REFRESH")
    r.add_argument("--no-p5", dest="phases_p5", action="store_false", help="skip GetTable/ListPath")
    r.add_argument("--listpath", choices=("auto", "on", "off"), default="auto",
                   help=f"auto: only up to {LISTPATH_AUTO_MAX_PATHS} paths")
    r.add_argument("--gettable-repeat", type=int, default=3)
    r.add_argument("--read-bps", type=int, default=0, help="slow sinks: bytes per second each")
    r.add_argument("--sink-rcvbuf", type=int, default=65536, help="SO_RCVBUF of slow sinks")
    r.add_argument("--poll-dut", action="store_true", help="poll `gobgp neighbor -j` at 2 Hz during P1")
    r.add_argument("--idle", type=float, default=5.0, help="P0 idle seconds")
    r.add_argument("--settle", type=float, default=15.0, help="P2 and P7 seconds")
    r.add_argument("--phase-timeout", type=float, default=0, help="seconds (0: scale with the shape)")
    r.add_argument("--dut-mem", type=parse_size, default=0, help="DUT memory limit (0: estimate)")
    r.add_argument("--gen-mem", type=parse_size, default=0)
    r.add_argument("--sink-mem", type=parse_size, default=0)
    r.add_argument("--ctl-mem", type=parse_size, default=0)
    r.add_argument("--allow-running", action="append", default=[], metavar="GLOB",
                   help="start even though containers with matching names are running (repeatable; for "
                        "long-lived services, not for other lab, build or test runs)")
    r.add_argument("--record-host-names", action="store_true",
                   help="also store the names and per-container usage of other containers on the host in the "
                        "bundle (default: counts and total usage only; names go to stderr)")
    r.add_argument("--keep", action="store_true", help="leave the containers up at the end")
    r.add_argument("--out", help="bundle directory (default: target/scale-runs/<stamp>-<shape>)")

    d = sub.add_parser("down", help="list, or remove, containers/networks labelled by this tool")
    dg = d.add_mutually_exclusive_group()
    dg.add_argument("--run-id", action="append", help="remove this run's objects (repeatable)")
    dg.add_argument("--all", action="store_true", help="remove every run's objects, in progress or not")
    ag = sub.add_parser("aggregate", help="medians over run bundles (absorbed transients left out)")
    ag.add_argument("bundles", nargs="+", metavar="BUNDLE")
    ag.add_argument("--json", action="store_true")
    sub.add_parser("selftest", help="scalegen selftest plus driver parser checks")
    a = p.parse_args()
    return {"build": cmd_build, "run": cmd_run, "down": cmd_down, "aggregate": cmd_aggregate,
            "selftest": cmd_selftest}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
