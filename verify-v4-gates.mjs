// Read-only exit-gate verifier for Candidate V4 (Blockers #1 CFG, #2 MPL-2.0, #4 Authenticode)
// Usage:
//   node verify-v4-gates.mjs --node <path-to-.node> [--pkg-dir <path-to-platform-pkg>]
import { existsSync, readFileSync, statSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import path from 'node:path';

function parseArgs(argv) {
  const out = { node: null, pkgDir: null };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--node') out.node = argv[++i];
    else if (argv[i] === '--pkg-dir') out.pkgDir = argv[++i];
  }
  return out;
}

function sha256File(filePath) {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex').toUpperCase();
}

function rvaToOffset(buf, sections, rva) {
  for (const s of sections) {
    const size = Math.max(s.virtualSize, s.sizeOfRawData);
    if (rva >= s.virtualAddress && rva < s.virtualAddress + size) {
      return s.pointerToRawData + (rva - s.virtualAddress);
    }
  }
  return null;
}

function checkPeCfg(filePath) {
  if (!filePath) return { status: 'SKIP', reason: 'no --node path given' };
  if (!existsSync(filePath)) return { status: 'MISSING', file: filePath };
  const buf = readFileSync(filePath);
  if (buf.length < 0x40 || buf.readUInt16LE(0) !== 0x5a4d) {
    return { status: 'FAIL', reason: 'not a valid MZ/PE binary', file: filePath };
  }
  const peOff = buf.readUInt32LE(0x3c);
  if (peOff + 24 > buf.length || buf.readUInt32LE(peOff) !== 0x00004550) {
    return { status: 'FAIL', reason: 'invalid PE signature', file: filePath };
  }
  const numSections = buf.readUInt16LE(peOff + 6);
  const optSize = buf.readUInt16LE(peOff + 20);
  const optOff = peOff + 24;
  const magic = buf.readUInt16LE(optOff);
  const isPe32Plus = magic === 0x20b;
  if (!isPe32Plus && magic !== 0x10b) {
    return { status: 'FAIL', reason: `unknown optional header magic 0x${magic.toString(16)}` };
  }
  const dllCharacteristics = buf.readUInt16LE(optOff + 70);
  const guardCfFlag = (dllCharacteristics & 0x4000) !== 0;

  const ddOff = optOff + (isPe32Plus ? 112 : 96);
  const numRva = buf.readUInt32LE(optOff + (isPe32Plus ? 108 : 92));
  const loadCfgRva = numRva > 10 ? buf.readUInt32LE(ddOff + 10 * 8) : 0;
  const loadCfgSize = numRva > 10 ? buf.readUInt32LE(ddOff + 10 * 8 + 4) : 0;

  const secOff = optOff + optSize;
  const sections = [];
  for (let i = 0; i < numSections; i++) {
    const o = secOff + i * 40;
    sections.push({
      virtualSize: buf.readUInt32LE(o + 8),
      virtualAddress: buf.readUInt32LE(o + 12),
      sizeOfRawData: buf.readUInt32LE(o + 16),
      pointerToRawData: buf.readUInt32LE(o + 20),
    });
  }

  let guardCFFunctionTable = null;
  let guardCFFunctionCount = null;
  if (loadCfgRva > 0 && loadCfgSize > 0) {
    const off = rvaToOffset(buf, sections, loadCfgRva);
    if (off !== null && off + (isPe32Plus ? 0x98 : 0x60) <= buf.length) {
      if (isPe32Plus) {
        guardCFFunctionTable = '0x' + buf.readBigUInt64LE(off + 0x80).toString(16);
        guardCFFunctionCount = Number(buf.readBigUInt64LE(off + 0x88));
      } else {
        guardCFFunctionTable = '0x' + buf.readUInt32LE(off + 0x54).toString(16);
        guardCFFunctionCount = buf.readUInt32LE(off + 0x58);
      }
    }
  }

  const ok = guardCfFlag && guardCFFunctionTable !== null && guardCFFunctionTable !== '0x0' && guardCFFunctionCount > 0;
  return {
    status: ok ? 'PASS' : 'FAIL',
    file: filePath,
    bytes: statSync(filePath).size,
    sha256: sha256File(filePath),
    peFormat: isPe32Plus ? 'PE32+' : 'PE32',
    dllCharacteristics: '0x' + dllCharacteristics.toString(16).padStart(4, '0'),
    guardCfFlag,
    loadCfgRva: '0x' + loadCfgRva.toString(16),
    loadCfgSize,
    guardCFFunctionTable,
    guardCFFunctionCount,
  };
}

function checkAuthenticode(filePath) {
  if (!filePath || !existsSync(filePath)) return { status: 'SKIP' };
  if (process.platform !== 'win32') return { status: 'SKIP', reason: 'non-win32 host' };
  const ps = `$s=Get-AuthenticodeSignature -LiteralPath $env:MYTH_CHECK_FILE; [pscustomobject]@{status=[string]$s.Status;subject=if($s.SignerCertificate){$s.SignerCertificate.Subject}else{$null};hasTimestamp=($null -ne $s.TimeStamperCertificate)}|ConvertTo-Json -Compress`;
  const r = spawnSync('powershell.exe', ['-NoProfile', '-Command', ps], {
    env: { ...process.env, MYTH_CHECK_FILE: filePath },
    encoding: 'utf8',
    timeout: 15000,
  });
  if (r.status !== 0) return { status: 'FAIL', error: (r.stderr || '').trim() };
  try {
    const parsed = JSON.parse(r.stdout.trim());
    return { status: parsed.status === 'Valid' ? 'PASS' : 'FAIL', ...parsed };
  } catch {
    return { status: 'FAIL', raw: r.stdout.trim() };
  }
}

function checkMplPackage(pkgDir) {
  if (!pkgDir) return { status: 'SKIP', reason: 'no --pkg-dir path given' };
  if (!existsSync(pkgDir)) return { status: 'MISSING', pkgDir };
  const required = ['LICENSE', 'THIRD-PARTY-NOTICES', 'SOURCE-OFFER.txt'];
  const present = {};
  const missing = [];
  for (const name of required) {
    const full = path.join(pkgDir, name);
    if (existsSync(full) && statSync(full).size > 0) {
      present[name] = { bytes: statSync(full).size, sha256: sha256File(full) };
    } else {
      missing.push(name);
    }
  }
  return {
    status: missing.length === 0 ? 'PASS' : 'FAIL',
    pkgDir,
    present,
    missing,
  };
}

const args = parseArgs(process.argv.slice(2));
const report = {
  checkedAt: new Date().toISOString(),
  blocker1_cfg: checkPeCfg(args.node),
  blocker4_authenticode: checkAuthenticode(args.node),
  blocker2_mplPackage: checkMplPackage(args.pkgDir),
};
console.log(JSON.stringify(report, null, 2));
const anyFail = Object.values(report).some((v) => v && typeof v === 'object' && v.status === 'FAIL');
process.exit(anyFail ? 1 : 0);
