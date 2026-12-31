// 轻量参数解析：不引入任何第三方依赖，支持 --key value / --key=value / --flag / --no-flag / 重复参数。

function add(flags, key, value) {
  if (!(key in flags)) { flags[key] = value; return; }
  if (Array.isArray(flags[key])) { flags[key].push(value); return; }
  flags[key] = [flags[key], value];
}

export function parseArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') { positional.push(...argv.slice(i + 1)); break; }
    if (a === '-h' || a === '--help') { flags.help = true; continue; }
    if (a.length > 2 && a.startsWith('--')) {
      let key = a.slice(2);
      let val;
      const eq = key.indexOf('=');
      if (eq >= 0) { val = key.slice(eq + 1); key = key.slice(0, eq); }
      else if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) { val = argv[++i]; }
      else val = true;
      if (val === true && key.startsWith('no-')) { key = key.slice(3); val = false; }
      add(flags, key, val);
    } else {
      positional.push(a);
    }
  }
  return { positional, flags };
}

export function flagString(flags, key, def = undefined) {
  const v = flags[key];
  if (v === undefined) return def;
  if (Array.isArray(v)) return String(v[v.length - 1]);
  return typeof v === 'boolean' ? String(v) : String(v);
}

export function flagBool(flags, key, def = false) {
  const v = flags[key];
  if (v === undefined) return def;
  if (typeof v === 'boolean') return v;
  if (Array.isArray(v)) return flagBool({ [key]: v[v.length - 1] }, key, def);
  const s = String(v).toLowerCase();
  if (['true', '1', 'yes', 'y', 'on'].includes(s)) return true;
  if (['false', '0', 'no', 'n', 'off'].includes(s)) return false;
  return def;
}

export function flagList(flags, key) {
  const v = flags[key];
  if (v === undefined) return [];
  const arr = Array.isArray(v) ? v : [v];
  return arr.flatMap((x) => String(x).split(',')).map((s) => s.trim()).filter(Boolean);
}

export function requireFlag(flags, key, hint) {
  const v = flagString(flags, key);
  if (v === undefined || v === '') throw new Error(`缺少参数 --${key}${hint ? `（${hint}）` : ''}`);
  return v;
}
