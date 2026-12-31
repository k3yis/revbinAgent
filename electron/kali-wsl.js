'use strict';
// Kali 执行通道的 WSL2 适配（纯函数，零 Electron 依赖，可单测）。
//
// 背景：原链路 = VMware vmrun 开机 + ssh2 远程执行，要求虚拟机开机、IP 固定、
// SSH 口令正确，且握手经常超时（实测多次 60s 白等后整轮转 local 兜底）。
// 现在默认改为 WSL2 通道：Windows 侧直接 `wsl.exe [-d <发行版>] -- bash -s`，
// 命令从 stdin 交给 bash —— 不需要 IP / SSH 服务，也没有多层引号转义的坑。
// SSH 通道仍保留（config.kali.transport = 'ssh'），老环境不回归。
//
// 这里只放能在无 Electron 的 Node 里直接跑的逻辑：解码、发行版列表解析、
// 发行版取舍、argv 构造、错误分类（前缀沿用 remote-exec.js 的 REMOTE_*）。

const { REMOTE_PREFIXES } = require('./remote-exec');

// wsl.exe 自己的宿主消息（如“没有具有所提供名称的分发”）是 UTF-16LE，
// 而发行版里程序的输出是 UTF-8。两者可能出现在同一段 stderr 里，所以按 NUL 字节
// 占比判断：UTF-16LE 的 ASCII 文本每隔一个字节就是 0x00。
function decodeWslOutput(input) {
  if (input == null) return '';
  if (typeof input === 'string') return input.replace(/\u0000/g, '');
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input);
  if (!buf.length) return '';
  let zeros = 0;
  for (let i = 1; i < buf.length; i += 2) if (buf[i] === 0) zeros++;
  const pairs = Math.floor(buf.length / 2);
  const text = (pairs > 0 && zeros / pairs > 0.4)
    ? buf.toString('utf16le')
    : buf.toString('utf8');
  return text.replace(/\u0000/g, '').replace(/^\uFEFF/, '');
}

// `wsl -l -v` 输出解析：
//   NAME      STATE           VERSION
// * Ubuntu    Stopped         2
// 返回 [{name, state, version, isDefault}]
function parseDistroList(text) {
  const out = [];
  const s = decodeWslOutput(text);
  for (const line of s.split(/\r?\n/)) {
    const t = line.trim();
    if (!t) continue;
    if (/^NAME\s+STATE\s+VERSION/i.test(t)) continue;
    const m = /^(\*)?\s*(\S+)\s+(\S+)\s+(\d+)\s*$/.exec(t);
    if (!m) continue;
    out.push({ name: m[2], state: m[3], version: Number(m[4]), isDefault: m[1] === '*' });
  }
  return out;
}

// 发行版取舍：
//   ① 设置里填了 wslDistro → 大小写不敏感匹配真实名字；不存在则照原样返回并标 found:false
//   ② 没填 → 优先名字含 kali 的发行版；否则退到默认发行版（wsl 默认会用它）；
//      再否则退到第一个非 docker 的发行版
// found 表示“要调用的发行版确实存在”（默认发行版也算存在，只是 isKali=false）
function resolveWslDistro(distros, configured) {
  const list = Array.isArray(distros) ? distros : [];
  const want = String(configured == null ? '' : configured).trim();
  if (want) {
    const hit = list.find((d) => String((d && d.name) || '').toLowerCase() === want.toLowerCase());
    return hit
      ? { name: hit.name, found: true, source: 'configured', isKali: /kali/i.test(hit.name), hint: '' }
      : {
        name: want, found: false, source: 'configured', isKali: /kali/i.test(want),
        hint: `WSL 发行版 ${want} 不存在；用 wsl -l -v 看已有发行版，把名字填到设置页的「WSL 发行版」里（任意发行版都可用，如 Ubuntu），或 wsl --install -d kali-linux 新装一个`,
      };
  }
  // docker-desktop / docker-desktop-data 不是给人用的发行版，不能当默认目标
  const usable = list.filter((d) => d && d.name && !/^docker-desktop/i.test(d.name));
  const kali = usable.find((d) => /kali/i.test(d.name));
  if (kali) return { name: kali.name, found: true, source: 'auto', isKali: true, hint: '' };
  const def = usable.find((d) => d.isDefault) || usable[0];
  if (def) {
    return {
      name: def.name, found: true, source: 'default', isKali: false,
      hint: `没找到名字含 kali 的发行版，用默认发行版 ${def.name} 执行（可用，不是配置错误）；想要 Kali 的预装工具包再考虑 wsl --install -d kali-linux`,
    };
  }
  return {
    name: '', found: false, source: 'none', isKali: false,
    hint: '没有任何可用的 WSL 发行版；在 Windows 上执行 wsl --install -d kali-linux（或 wsl --install -d Ubuntu）',
  };
}

// 把命令从 stdin 喂给 bash：避免 JSON/引号/glob 在 wsl.exe → shell 的多层转义里被吃掉。
// 不加 -l：登录 shell 会加载 profile（慢，还可能往 stdout 打欢迎语污染输出）；
// 也不走发行版默认 shell（Kali 是 zsh：未匹配 glob 会直接报错中止整条命令）。
function buildWslArgs(distro) {
  const d = String(distro == null ? '' : distro).trim();
  return d ? ['-d', d, '--', 'bash', '-s'] : ['--', 'bash', '-s'];
}

// `bash -s` 是**非登录 shell**：不读 /etc/profile（apps-bin-path.sh 不会跑），
// 所以 /snap/bin、~/.local/bin 这类目录不在 PATH 里。实测 WSL(Ubuntu) 里 snap 装的
// upx 就在 /snap/bin/upx，但 `wsl -d Ubuntu -- bash -s` 下 `which upx` 为空、
// `upx: command not found` → AI 据此判定"没装"，转去 apt-get install upx-ucl / pip download。
// 在用户命令前补一行 PATH（只追加，不动已有顺序，也不改 argv 形态）。
const WSL_EXTRA_PATH = '/snap/bin:$HOME/.local/bin:$HOME/.cargo/bin:$HOME/go/bin:/usr/local/go/bin';
function wrapWslCommand(command) {
  const body = String(command == null ? '' : command);
  return `export PATH="$PATH:${WSL_EXTRA_PATH}"\n${body}`;
}

// WSL 通道的错误分类：前缀与 SSH 通道共用 REMOTE_*，AI 侧的失败处理逻辑不用改。
// input: {success, exitCode, stdout, stderr, error, distro, distroFound, wslAvailable, timedOut}
function classifyWslError(input) {
  const i = input || {};
  const distro = String(i.distro == null ? '' : i.distro).trim() || '(默认发行版)';
  const target = `wsl:${distro}`;
  const raw = String(i.error == null ? '' : i.error);
  const rawAll = raw + '\n' + String(i.stderr == null ? '' : i.stderr) + '\n' + String(i.stdout == null ? '' : i.stdout);

  if (i.wslAvailable === false) {
    return {
      code: REMOTE_PREFIXES.REMOTE_UNCONFIGURED,
      message: `${REMOTE_PREFIXES.REMOTE_UNCONFIGURED} wsl（未检测到 WSL2：wsl.exe 不存在）；`
        + '先装 WSL2（管理员 PowerShell：wsl --install；Kali 是 wsl --install -d kali-linux，Ubuntu 是 wsl --install -d Ubuntu，都可用）',
      isError: true,
    };
  }
  if (i.timedOut === true || /WSL 执行超时/.test(raw)) {
    return {
      code: REMOTE_PREFIXES.REMOTE_TIMEOUT,
      message: `${REMOTE_PREFIXES.REMOTE_TIMEOUT} ${target}（WSL 执行超时）；`
        + `首次启动发行版较慢，可先在 Windows 上预热一次（wsl -l -v 看发行版名 → wsl -d <发行版> -- true），或调大 timeout_ms`,
      isError: true,
    };
  }
  if (i.distroFound === false
    || /no distribution with the supplied name|WSL_E_DISTRO_NOT_FOUND|0x8007019e|has no installed distributions|not installed/i.test(rawAll)) {
    return {
      code: REMOTE_PREFIXES.REMOTE_UNCONFIGURED,
      message: `${REMOTE_PREFIXES.REMOTE_UNCONFIGURED} ${target}（WSL 发行版不可用）；`
        + 'wsl -l -v 看已有发行版（任意 Linux 发行版都可用，如 Ubuntu），把名字填到设置页的「WSL 发行版」；一个都没有再 wsl --install -d kali-linux',
      isError: true,
    };
  }
  if (i.success === false || (i.exitCode != null && Number(i.exitCode) !== 0)) {
    const hasErr = !!(i.stderr && String(i.stderr).trim());
    const hasOut = !!(i.stdout && String(i.stdout).trim());
    if (hasErr || hasOut || Number.isFinite(Number(i.exitCode))) {
      const detail = (hasErr ? String(i.stderr) : (hasOut ? String(i.stdout) : raw)).trim().slice(0, 400);
      return {
        code: REMOTE_PREFIXES.REMOTE_CMD_FAILED,
        message: `${REMOTE_PREFIXES.REMOTE_CMD_FAILED} ${target}（命令在 WSL 内执行失败，通道正常）：${detail}`,
        isError: true,
      };
    }
    return {
      code: REMOTE_PREFIXES.REMOTE_REFUSED,
      message: `${REMOTE_PREFIXES.REMOTE_REFUSED} ${target}（${raw || 'WSL 执行失败'}）`,
      isError: true,
    };
  }
  return { code: REMOTE_PREFIXES.OK, message: '', isError: false };
}

module.exports = {
  decodeWslOutput, parseDistroList, resolveWslDistro, buildWslArgs, classifyWslError,
  wrapWslCommand, WSL_EXTRA_PATH,
};
