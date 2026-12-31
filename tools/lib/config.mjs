// 工作区配置：全部默认相对路径，不含任何机器相关绝对路径或密钥。
import fs from 'node:fs';
import path from 'node:path';
import { readJson, writeJsonAtomic, ensureDir } from './io.mjs';

export const DEFAULT_CONFIG = {
  schemaVersion: 1,
  workspaceName: 'RevBin-Workspace',
  language: 'zh-CN',
  paths: {
    // 本仓库布局：Wiki / Skill 就在仓库根下；检索与备份会包含 Wiki。
    // （旧 <根>/app 布局的包只需在 config/config.json 里写成 app/wiki、app/skills。）
    wikiDir: 'wiki',
    skillsDir: 'skills',
  },
  cases: {
    defaultStatus: 'active',
    defaultCompetition: '未分类',
  },
  search: {
    engine: 'sqlite',
    maxBodyBytes: 262144,
    maxResults: 50,
  },
  writeup: {
    defaultStyle: 'short',
    vaultPath: '',
  },
  backup: {
    retain: 30,
  },
};

function mergeDeep(a, b) {
  if (Array.isArray(a) || Array.isArray(b)) return b === undefined ? a : b;
  if (a && typeof a === 'object' && b && typeof b === 'object') {
    const out = { ...a };
    for (const [k, v] of Object.entries(b)) out[k] = mergeDeep(a[k], v);
    return out;
  }
  return b === undefined ? a : b;
}

export function configFile(root) { return path.join(root, 'config', 'config.json'); }

export function ensureConfig(root) {
  const file = configFile(root);
  if (!fs.existsSync(file)) {
    ensureDir(path.dirname(file));
    writeJsonAtomic(file, DEFAULT_CONFIG);
  }
}

export function loadConfig(root) {
  const custom = readJson(configFile(root), {});
  const merged = mergeDeep(structuredClone(DEFAULT_CONFIG), custom && typeof custom === 'object' ? custom : {});
  if (process.env.RE_WORKSPACE_HOME) merged._rootOverride = process.env.RE_WORKSPACE_HOME;
  return merged;
}

/** 允许通过 CLI 修改的非敏感配置键。 */
export const SETTABLE_KEYS = new Set([
  'workspaceName', 'language',
  'paths.wikiDir', 'paths.skillsDir',
  'cases.defaultStatus', 'cases.defaultCompetition',
  'search.engine', 'search.maxBodyBytes', 'search.maxResults',
  'writeup.defaultStyle', 'writeup.vaultPath',
  'backup.retain',
]);

export function setConfigKey(root, dottedKey, rawValue) {
  if (!SETTABLE_KEYS.has(dottedKey)) {
    throw new Error(`不允许修改配置键：${dottedKey}。可修改键：${[...SETTABLE_KEYS].join(', ')}`);
  }
  const custom = readJson(configFile(root), {});
  const parts = dottedKey.split('.');
  let cur = custom;
  for (let i = 0; i < parts.length - 1; i++) {
    if (typeof cur[parts[i]] !== 'object' || cur[parts[i]] === null) cur[parts[i]] = {};
    cur = cur[parts[i]];
  }
  let value = rawValue;
  if (/^-?\d+$/.test(rawValue)) value = Number(rawValue);
  else if (rawValue === 'true') value = true;
  else if (rawValue === 'false') value = false;
  cur[parts[parts.length - 1]] = value;
  custom.schemaVersion = custom.schemaVersion || 1;
  writeJsonAtomic(configFile(root), custom);
  return value;
}
