"use strict";
// SMB-3-Zugriff (Signierung/Verschluesselung) ueber smb3-client
const path = require("path").posix;
const { decrypt, sha256 } = require("./geheim");
let mod = null;
const smbMod = async () => mod || (mod = await import("smb3-client"));

// Pfadsegmente bereinigen: keine Laufwerks-/Steuerzeichen, kein ".."
function segment(s) {
  return String(s == null ? "" : s).replace(/[\\:*?"<>|\x00-\x1f]/g, "-").replace(/^\.+$/, "-").trim().replace(/\s+/g, " ").slice(0, 120);
}
function relPath(...teile) {
  return teile.filter((x) => x != null && x !== "").join("/").split("/").map(segment).filter((x) => x && x !== "-").join("/");
}
async function withClient(cfg, fn) {
  if (!cfg || !cfg.host || !cfg.freigabe || !cfg.benutzer) throw new Error("SMB-Ablage ist nicht konfiguriert (Plugin-Einstellungen saltcorn-smb-ablage)");
  const { Client } = await smbMod();
  const c = new Client({ host: cfg.host, port: Number(cfg.port) || 445, domain: cfg.domain || "", username: cfg.benutzer, password: decrypt(cfg.passwort_enc),
    signing: cfg.signierung || "required", encryption: cfg.verschluesselung || "required", connectTimeout: 10000, requestTimeout: 60000 });
  await c.connect();
  try { return await fn(c); } finally { try { await c.close(); } catch (_) {} }
}
const full = (cfg, rel) => [cfg.freigabe, cfg.basis, rel].filter(Boolean).join("/").replace(/\/+/g, "/");
const strip = (cfg, p) => p.slice(full(cfg, "").length + 1);
async function mkdirp(c, dir) {
  const parts = dir.split("/"); let cur = parts.shift();
  for (const p of parts) { cur += "/" + p; try { await c.mkdir(cur); } catch (e) { if (e.code !== "EEXIST") throw e; } }
}
async function exists(c, p) { try { await c.stat(p); return true; } catch (e) { if (e.code === "ENOENT") return false; throw e; } }
// freier Zielname; gleicher Inhalt => vorhandene Datei wird uebernommen (nie ueberschreiben)
async function freeName(c, target, hash) {
  const ext = path.extname(target), base = target.slice(0, target.length - ext.length);
  for (let i = 1; i < 100; i++) {
    const cand = i === 1 ? target : `${base}_${i}${ext}`;
    if (!(await exists(c, cand))) return { path: cand, existing: false };
    if (hash && sha256(await c.readFile(cand)) === hash) return { path: cand, existing: true };
  }
  throw new Error("Kein freier Dateiname: " + target);
}
async function put(cfg, rel, buf) {
  const hash = sha256(buf);
  return withClient(cfg, async (c) => {
    const target = full(cfg, rel);
    await mkdirp(c, path.dirname(target));
    const fn = await freeName(c, target, hash);
    if (!fn.existing) {
      const tmp = path.join(path.dirname(target), `.sc-tmp-${process.pid}-${Date.now()}`);
      await c.writeFile(tmp, buf);
      await c.rename(tmp, fn.path);
      if (sha256(await c.readFile(fn.path)) !== hash) throw new Error("Prüfsumme nach Ablage abweichend: " + fn.path);
    }
    return { pfad: strip(cfg, fn.path), hash, vorhanden: fn.existing };
  });
}
async function move(cfg, fromRel, toRel, hash, bufFallback) {
  return withClient(cfg, async (c) => {
    const from = full(cfg, fromRel), target = full(cfg, toRel);
    if (from === target) return { pfad: fromRel, hash };
    await mkdirp(c, path.dirname(target));
    const fn = await freeName(c, target, hash);
    if (!(await exists(c, from))) {
      if (fn.existing) return { pfad: strip(cfg, fn.path), hash };
      if (!bufFallback) throw new Error("Quelldatei fehlt in der Ablage: " + fromRel);
      await c.writeFile(fn.path, bufFallback);
    } else if (fn.existing) { await c.rm(from); return { pfad: strip(cfg, fn.path), hash }; }
    else await c.rename(from, fn.path);
    if (hash && sha256(await c.readFile(fn.path)) !== hash) throw new Error("Prüfsumme nach Verschieben abweichend: " + fn.path);
    return { pfad: strip(cfg, fn.path), hash };
  });
}
async function get(cfg, rel) { return withClient(cfg, (c) => c.readFile(full(cfg, rel))); }
async function test(cfg) {
  return withClient(cfg, async (c) => {
    const dir = full(cfg, "_Verbindungstest");
    await mkdirp(c, dir);
    const p = `${dir}/test-${Date.now()}.txt`;
    await c.writeFile(p, Buffer.from("saltcorn-smb-ablage Verbindungstest"));
    const ok = (await c.readFile(p)).toString().includes("Verbindungstest");
    await c.rm(p);
    try { await c.rmdir(dir); } catch (_) {}
    return ok;
  });
}
module.exports = { put, move, get, test, relPath, segment };
