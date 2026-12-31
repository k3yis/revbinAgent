#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""emu_boot.py — MuMu 模拟器开机 / adb 端口发现 / RevBin config 写回 / frida-server 推送

为什么需要：RevBin 的「一键就绪」是 checkEmulatorStatus() + startNoxEmulator()，
它依赖三个前提：emulator.nox_path / emulator.adb_port / tools.nox_adb。
三者任一为空或不对，就退化成「模型只能说『请手动开模拟器』→ adb 端口连不上 →
PATH 里的 adb 与模拟器自带 adb 互相顶掉」。MuMu NX（Android 12）既没有 Nox.exe
也不认 -clone: 参数，只能靠 MuMuManager.exe 控制实例，所以这里把
「起实例 → 探 adb 端口 → 写回 config → 自检 adb devices」压成一条命令。

用法（在 RevBin 根目录）:
  python tools/mobile/emu_boot.py status
  python tools/mobile/emu_boot.py write-config
  python tools/mobile/emu_boot.py boot --timeout 180
  python tools/mobile/emu_boot.py boot -w            # 起实例 + 顺带回写 config
  python tools/mobile/emu_boot.py frida-server --download --start
  python tools/mobile/emu_boot.py frida-server --start-only   # 设备上已有那份就直接拉起

产物 mumu_launch.bat 由 write-config 现场生成（内含**本机** MuMu 绝对路径），
已在 .gitignore 中排除，任何机器首次运行 write-config 即可重建。

选项:
  --manager PATH   MuMuManager.exe（默认按 MUMU_MANAGER / MUMU_HOME / PATH / %ProgramFiles% 顺序探测）
  --vmindex N      实例序号（默认 1，即 MuMuManager "info --vmindex all" 的 index）
  --config PATH    RevBin config.json（默认 %APPDATA%\\revbin\\config.json）
  --adb PATH       adb（默认用模拟器自带 adb，避免和 PATH 里的 adb 版本互顶）
"""
import argparse
import glob
import json
import lzma
import os
import shutil
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
LAUNCHER = os.path.join(HERE, "mumu_launch.bat")
NO_WINDOW = 0x08000000 if os.name == "nt" else 0

# MuMu 没有统一的注册表项，装在哪个盘/哪个目录各家都不一样：候选路径一律**由环境变量推导**，
# 不写死盘符（个人安装目录用 MUMU_HOME 指过去即可）。
MUMU_SUBDIRS = [
    os.path.join("nx_main", "MuMuManager.exe"),
    os.path.join("MuMu", "nx_main", "MuMuManager.exe"),
    os.path.join("Netease", "MuMuPlayer-12.0", "shell", "MuMuManager.exe"),
    os.path.join("Netease", "MuMuPlayer-12.0", "nx_main", "MuMuManager.exe"),
    os.path.join("Netease", "MuMuPlayer-12.0", "emulator", "nemu", "MuMuManager.exe"),
]


def manager_candidates():
    """候选 Manager 路径：MUMU_HOME（安装根目录）→ %ProgramFiles% / %ProgramFiles(x86)% / %LOCALAPPDATA%\\Programs。"""
    roots = []
    home = os.environ.get("MUMU_HOME")
    if home:
        roots.append(home)
    for var in ("ProgramFiles", "ProgramFiles(x86)"):
        if os.environ.get(var):
            roots.append(os.environ[var])
    local = os.environ.get("LOCALAPPDATA")
    if local:
        roots.append(os.path.join(local, "Programs"))
    return [os.path.join(root, sub) for root in roots for sub in MUMU_SUBDIRS]


def log(msg=""):
    print(msg, flush=True)


def run(argv, timeout=30):
    """跑一条命令，返回 (rc, 合并输出)。Windows 下不弹控制台窗口。"""
    try:
        p = subprocess.run(argv, capture_output=True, timeout=timeout,
                           creationflags=NO_WINDOW)
    except FileNotFoundError:
        return 127, "找不到可执行文件: %s" % argv[0]
    except subprocess.TimeoutExpired:
        return 124, "超时 %ss: %s" % (timeout, " ".join(str(a) for a in argv))
    out = (p.stdout or b"") + (p.stderr or b"")
    return p.returncode, out.decode("utf-8", "replace").strip()


def find_manager(explicit=None):
    for cand in [explicit, os.environ.get("MUMU_MANAGER")] + manager_candidates():
        if cand and os.path.isfile(cand):
            return os.path.abspath(cand)
    return shutil.which("MuMuManager.exe") or shutil.which("MuMuManager")


def vm_configs(manager):
    """MuMu 实例目录有两种布局：新版 <root>/vms，老版 <root>/emulator/nemu/vms。"""
    base = os.path.dirname(manager)
    pats = []
    for up in (os.path.join(base, os.pardir), base):
        pats.append(os.path.join(up, "vms", "*", "configs", "vm_config.json"))
        pats.append(os.path.join(up, "emulator", "nemu", "vms", "*",
                                 "configs", "vm_config.json"))
    found = []
    for pat in pats:
        for hit in glob.glob(os.path.normpath(pat)):
            if hit not in found:
                found.append(hit)
    return found


def adb_port_of(manager, index):
    """读实例 vm_config.json 的 vm.nat.port_forward.adb.host_port（每个实例不同）。"""
    if not manager:
        return 0
    for cfg in vm_configs(manager):
        vm_dir = os.path.dirname(os.path.dirname(cfg))
        if not os.path.basename(vm_dir).endswith("-%s" % index):
            continue
        try:
            with open(cfg, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            port = (data.get("vm", {}).get("nat", {}).get("port_forward", {})
                    .get("adb", {}).get("host_port"))
        except (ValueError, OSError) as exc:
            log("[warn] 解析 %s 失败: %s" % (cfg, exc))
            continue
        if port:
            return int(port)
    return 0


def find_adb(manager, explicit=None, cfg=None):
    """优先用模拟器自带 adb：PATH 里的 adb 版本不同会互相 kill-server（见 app.js:2636）。"""
    cands = [explicit]
    if cfg:
        cands.append((cfg.get("tools") or {}).get("nox_adb"))
    if manager:
        base = os.path.dirname(manager)
        cands += [
            os.path.join(base, "adb.exe"),
            os.path.normpath(os.path.join(base, os.pardir, "nx_main", "adb.exe")),
            os.path.normpath(os.path.join(base, os.pardir, "nx_device", "12.0",
                                          "shell", "adb.exe")),
            os.path.join(base, "shell", "adb.exe"),
            os.path.normpath(os.path.join(base, os.pardir, "emulator", "nemu", "adb.exe")),
        ]
    for cand in cands:
        if cand and os.path.isfile(cand):
            return os.path.abspath(cand)
    return shutil.which("adb") or "adb"


def instances(manager):
    """MuMuManager info --vmindex all → {index: {...}}；失败返回 {}。"""
    rc, out = run([manager, "info", "--vmindex", "all"], timeout=25)
    head, tail = out.find("{"), out.rfind("}")
    if head < 0 or tail < head:
        return {}
    try:
        data = json.loads(out[head:tail + 1])
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def adb_devices(adb):
    """返回 (在线 serial 列表, 原始输出)。只认状态为 device 的行。"""
    rc, out = run([adb, "devices"], timeout=25)
    serials = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            serials.append(parts[0])
    return serials, out


def default_config():
    base = os.environ.get("APPDATA") or os.path.expanduser("~")
    return os.path.join(base, "revbin", "config.json")


def load_cfg(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def save_cfg(path, data):
    """先留 .bak，再写临时文件 + os.replace（Electron 侧同时在读，避免读半截）。"""
    if os.path.isfile(path):
        shutil.copy2(path, path + ".bak")
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    os.replace(tmp, path)


def write_launcher(manager, index):
    """生成 mumu_launch.bat —— startNoxEmulator() 只认 exe/bat，又不认 MuMu 的参数。

    注意：vmindex 是**生成时写死**在 bat 里的（startNoxEmulator 不会传实例号），
    换实例要重跑 `write-config --vmindex N`。
    """
    lines = [
        "@echo off",
        "rem generated by tools/mobile/emu_boot.py -- RevBin emulator.nox_path target.",
        "rem startNoxEmulator() run-tool-args: nox_path + \"-clone:<nox_instance>\".",
        "rem Extra args are ignored on purpose; MuMu is driven by MuMuManager control.",
        'start "" "%s" control --vmindex %s launch' % (manager, index),
        "exit /b 0",
        "",
    ]
    with open(LAUNCHER, "w", encoding="ascii", newline="\r\n") as fh:
        fh.write("\n".join(lines))
    return LAUNCHER


def build_ctx(args):
    cfg_path = args.config or default_config()
    cfg = load_cfg(cfg_path)
    manager = find_manager(args.manager)
    adb = find_adb(manager, args.adb, cfg)
    return {"manager": manager, "adb": adb, "cfg": cfg, "cfg_path": cfg_path,
            "vmindex": getattr(args, "vmindex", 1),
            "timeout": getattr(args, "timeout", 150),
            "write": getattr(args, "write", False)}


def cmd_status(ctx, args):
    cfg = ctx["cfg"]
    log("manager : %s" % ctx["manager"])
    log("adb     : %s" % ctx["adb"])
    log("config  : %s" % ctx["cfg_path"])
    log("  emulator.adb_port    = %s" % (cfg.get("emulator") or {}).get("adb_port"))
    log("  emulator.nox_path    = %r" % (cfg.get("emulator") or {}).get("nox_path"))
    log("  emulator.nox_instance= %r" % (cfg.get("emulator") or {}).get("nox_instance"))
    log("  tools.nox_adb        = %r" % (cfg.get("tools") or {}).get("nox_adb"))
    if ctx["manager"]:
        for key, item in sorted(instances(ctx["manager"]).items()):
            log("instance %s: %s | android=%s | started=%s | adb_port=%s" % (
                key, item.get("name"), item.get("android_version"),
                item.get("is_android_started"),
                adb_port_of(ctx["manager"], key) or "?"))
    else:
        log("[warn] 没找到 MuMuManager.exe（用 --manager 指定）")
    serials, raw = adb_devices(ctx["adb"])
    log("adb devices: %s" % (serials or "（空）"))
    if not serials:
        log("  raw: %s" % " ".join(raw.split()))
    return 0


def cmd_write_config(ctx, args):
    """把 nox_adb / adb_port / nox_path / nox_instance 写进 RevBin config.json。"""
    manager, adb, index = ctx["manager"], ctx["adb"], ctx["vmindex"]
    if not manager:
        log("[fail] 没找到 MuMuManager.exe，先 --manager 指定")
        return 1
    port = adb_port_of(manager, index)
    if not port:
        log("[fail] 读不到实例 %s 的 adb 端口（实例还没创建？先看 MuMuManager info --vmindex all）" % index)
        return 1
    launcher = write_launcher(manager, index)
    log("已写 %s" % launcher)
    cfg = ctx["cfg"]
    want = [(("tools", "nox_adb"), adb),
            (("emulator", "adb_port"), int(port)),
            (("emulator", "nox_path"), launcher),
            (("emulator", "nox_instance"), "MuMu-%s" % index)]
    changed = []
    for (sec, key), val in want:
        cfg.setdefault(sec, {})
        if cfg[sec].get(key) != val:
            changed.append("  %s.%s: %r -> %r" % (sec, key, cfg[sec].get(key), val))
            cfg[sec][key] = val
    if not changed:
        log("config 已是最新：%s" % ctx["cfg_path"])
    else:
        save_cfg(ctx["cfg_path"], cfg)
        log("config 更新（备份 .bak）：%s" % ctx["cfg_path"])
        for line in changed:
            log(line)
    return 0


def cmd_boot(ctx, args):
    """起 MuMu 实例 → 等 adb 上线（-w 顺带回写 config）。"""
    manager, adb, index, timeout = (ctx["manager"], ctx["adb"],
                                    ctx["vmindex"], ctx["timeout"])
    if not manager:
        log("[fail] 没找到 MuMuManager.exe")
        return 1
    port = adb_port_of(manager, index)
    if not port:
        log("[fail] 读不到实例 %s 的 adb 端口" % index)
        return 1
    serial = "127.0.0.1:%s" % port
    serials, _ = adb_devices(adb)
    if serial not in serials:
        info = instances(manager).get(str(index)) or {}
        if not info.get("is_process_started"):
            log("启动实例 %s（%s）…" % (index, info.get("name", "?")))
            rc, out = run([manager, "control", "--vmindex", str(index), "launch"],
                          timeout=90)
            log("  control launch rc=%s %s" % (rc, " ".join(out.split())[:160]))
        else:
            log("实例 %s 进程已在，等 Android 起来…" % index)
    t0, ok = time.time(), False
    while time.time() - t0 < timeout:
        run([adb, "connect", serial], timeout=15)
        serials, _ = adb_devices(adb)
        if serial in serials:
            ok = True
            break
        time.sleep(3)
    if not ok:
        log("[fail] %ss 内 %s 没上线：看模拟器窗口 / MuMuManager info --vmindex %s"
            % (timeout, serial, index))
        return 1
    log("[ok] adb 在线 %s（%.0fs）" % (serial, time.time() - t0))
    rc, out = run([adb, "-s", serial, "shell", "getprop",
                   "ro.build.version.release"], timeout=20)
    log("android release = %s" % (out.splitlines()[-1] if out else "?"))
    if ctx["write"]:
        return cmd_write_config(ctx, args)
    if (ctx["cfg"].get("emulator") or {}).get("adb_port") != port:
        log("[hint] config 里的 adb_port 不是 %s，跑一次 write-config 回写" % port)
    return 0


def frida_dir():
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    path = os.path.join(base, "revbin", "frida")
    os.makedirs(path, exist_ok=True)
    return path


def detect_frida_version():
    """frida-server 必须与客户端同版本，否则 connection closed（app.js checkFridaVersionMatch）。"""
    cli = shutil.which("frida")
    if cli:
        rc, out = run([cli, "--version"], timeout=25)
        ver = out.strip().splitlines()[-1].strip() if out.strip() else ""
        if rc == 0 and ver[:1].isdigit():
            return ver
    return "17.31.1"


def download_frida(ver, abi):
    """从 GitHub Release 取 frida-server-<ver>-android-<abi>.xz 并解压到 %LOCALAPPDATA%。"""
    url = ("https://github.com/frida/frida/releases/download/%s/"
           "frida-server-%s-android-%s.xz" % (ver, ver, abi))
    dst = os.path.join(frida_dir(), "frida-server-%s-android-%s" % (ver, abi))
    log("下载 %s" % url)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "revbin/emu_boot"})
        with urllib.request.urlopen(req, timeout=180) as resp:
            with open(dst + ".xz", "wb") as fh:
                shutil.copyfileobj(resp, fh)
        with lzma.open(dst + ".xz") as src, open(dst, "wb") as out:
            shutil.copyfileobj(src, out)
        os.remove(dst + ".xz")
    except Exception as exc:  # noqa: BLE001
        log("[fail] 下载/解压失败: %s" % exc)
        return None
    log("已保存 %s（%.1f MB）" % (dst, os.path.getsize(dst) / 1048576.0))
    return dst


def cmd_frida(ctx, args):
    """push frida-server 到 /data/local/tmp 并按需拉起 + adb forward。"""
    adb = ctx["adb"]
    serial = args.serial
    if not serial:
        port = adb_port_of(ctx["manager"], ctx["vmindex"])
        serial = "127.0.0.1:%s" % port if port else ""
    if not serial:
        log("[fail] 没有可用设备串号（先 emu_boot.py boot，或 --serial 127.0.0.1:16416）")
        return 1
    rc, abi = run([adb, "-s", serial, "shell", "getprop", "ro.product.cpu.abi"],
                  timeout=20)
    abi = abi.strip().splitlines()[-1].strip() if abi.strip() else ""
    if not abi:
        log("[fail] %s 不在线（adb connect %s 后重试）" % (serial, serial))
        return 1
    ver = args.version or detect_frida_version()
    log("device=%s abi=%s frida-server=%s" % (serial, abi, ver))
    if args.start_only:
        # 设备上已经有一份（MuMu 镜像里常自带 /data/local/tmp/frida-server）就不必再推 170MB
        rc, out = run([adb, "-s", serial, "shell",
                       "/data/local/tmp/frida-server --version"], timeout=30)
        log("设备侧 frida-server 版本: %s" % (" ".join(out.split())[:60] or rc))
        if rc != 0:
            log("[fail] 设备上没有可用的 /data/local/tmp/frida-server（去掉 --start-only 走 push）")
            return 1
    else:
        local = args.push
        if not local:
            local = os.path.join(frida_dir(), "frida-server-%s-android-%s" % (ver, abi))
        if not os.path.isfile(local):
            if not args.download:
                log("[warn] 本地没有 %s —— 加 --download 下同版本，或用 --start-only 直接用设备上那份"
                    % local)
                return 1
            local = download_frida(ver, abi)
            if not local:
                return 1
        rc, out = run([adb, "-s", serial, "push", local,
                       "/data/local/tmp/frida-server"], timeout=300)
        log("push rc=%s %s" % (rc, " ".join(out.split())[-120:]))
        if rc != 0:
            return 1
        run([adb, "-s", serial, "shell", "chmod 755 /data/local/tmp/frida-server"],
            timeout=30)
        if not args.start:
            return 0
    rc, uid = run([adb, "-s", serial, "shell", "id -u"], timeout=15)
    run_as_root = uid.strip() == "0"
    log("adb shell uid=%s（%s）" % (uid.strip(), "root" if run_as_root else "非 root，走 su"))

    def shell(cmdstr, timeout=20):
        return run([adb, "-s", serial, "shell", cmdstr], timeout=timeout)

    def as_root(cmdstr):
        """shell uid 是 2000 时，pkill/启动都得包一层 su，否则杀不动 root 进程。"""
        return cmdstr if run_as_root else "su -c '%s'" % cmdstr

    def server_running():
        rc2, out2 = shell("ps -A | grep -c frida-server", timeout=20)
        num = out2.split()[-1] if out2.split() else ""
        return num.isdigit() and int(num) > 0

    shell(as_root("pkill -f frida-server"), timeout=15)
    time.sleep(1)
    # 三种拉起方式按成功率排：镜像自带脚本（pkill→nohup→sleep 2→记 ps）最稳，
    # 光 nohup 有时会随 su 会话一起被回收，再退到 setsid。
    attempts = [
        as_root("sh /data/local/tmp/startfrida.sh"),
        as_root("nohup /data/local/tmp/frida-server >>/data/local/tmp/frida.log 2>&1 &"),
        as_root("setsid /data/local/tmp/frida-server >>/data/local/tmp/frida.log 2>&1 &"),
    ]
    started = False
    for cmdstr in attempts:
        rc, out = shell(cmdstr, timeout=30)
        time.sleep(2)
        if server_running():
            started = True
            break
        log("[warn] 这次没起来（rc=%s %s），换下一种方式"
            % (rc, " ".join(out.split())[:120]))
    if not started:
        tail = " ".join(shell("cat /data/local/tmp/frida.log").split())[-300:]
        log("[fail] frida-server 起不来；设备侧 frida.log: %s" % (tail or "(空)"))
        return 1
    rc, out = run([adb, "-s", serial, "forward", "tcp:%d" % args.fport,
                   "tcp:%d" % args.fport], timeout=20)
    log("forward rc=%s %s" % (rc, out))
    ok = False
    for _ in range(10):
        rc, out = run(["frida-ps", "-H", "127.0.0.1:%d" % args.fport], timeout=30)
        if rc == 0:
            ok = True
            break
        time.sleep(2)
    if ok:
        log("[ok] frida-server 就绪：-H 127.0.0.1:%d" % args.fport)
        return 0
    tail = " ".join(shell("cat /data/local/tmp/frida.log").split())[-300:]
    log("[fail] frida-ps 连不上：%s" % " ".join(out.split())[:200])
    log("       设备侧 frida.log: %s" % (tail or "(空)"))
    return 1


def main(argv=None):
    # 默认 utf-8（重定向到文件/被 Electron 捕获时最省事）；调用方显式设了
    # PYTHONIOENCODING=gbk 就尊重它（cmd 控制台直接看中文时用）
    if not os.environ.get("PYTHONIOENCODING"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--manager", help="MuMuManager.exe 路径")
    common.add_argument("--adb", help="adb 路径")
    common.add_argument("--config", help="RevBin config.json 路径")
    common.add_argument("--vmindex", type=int, default=1, help="MuMu 实例序号")
    parser = argparse.ArgumentParser(
        description="MuMu 模拟器开机 / adb 端口发现 / RevBin config 回写 / frida-server 推送")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("status", parents=[common],
                   help="看实例、adb 端口、config 现状").set_defaults(func=cmd_status)
    sub.add_parser("write-config", parents=[common],
                   help="写 mumu_launch.bat 并回写 config.json").set_defaults(
                       func=cmd_write_config)
    boot = sub.add_parser("boot", parents=[common], help="起实例并等 adb 上线")
    boot.add_argument("--timeout", type=int, default=150)
    boot.add_argument("-w", "--write", action="store_true", help="顺带回写 config")
    boot.set_defaults(func=cmd_boot)
    fr = sub.add_parser("frida-server", parents=[common],
                        help="push frida-server（可选 --download / --start）")
    fr.add_argument("--download", action="store_true", help="从 GitHub 下同版本 frida-server")
    fr.add_argument("--push", help="本地 frida-server 二进制路径")
    fr.add_argument("--start", action="store_true", help="拉起服务 + forward + frida-ps 自检")
    fr.add_argument("--start-only", action="store_true",
                    help="不 push，直接用设备上已有的 frida-server（隐含 --start）")
    fr.add_argument("--version", help="frida-server 版本（默认取本机 frida CLI）")
    fr.add_argument("--fport", type=int, default=27042)
    fr.add_argument("--serial", help="设备串号，默认 127.0.0.1:<adb_port>")
    fr.set_defaults(func=cmd_frida)
    args = parser.parse_args(argv)
    if getattr(args, "start_only", False):
        args.start = True
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    return args.func(build_ctx(args), args)


if __name__ == "__main__":
    sys.exit(main())
