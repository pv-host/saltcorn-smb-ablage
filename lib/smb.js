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
// Pfadaufbau: Freigabe / Basisverzeichnis (vorhanden, wird nie angelegt) / Ablageverzeichnis (wird bei Bedarf angelegt) / relativer Pfad
const norm = (x) => String(x || "").replace(/\\/g, "/").replace(/\/+/g, "/").replace(/^\/+|\/+$/g, "").trim();
// Freigabe darf auch als \\server\freigabe oder freigabe/unterordner eingetragen werden
function teile(cfg) {
  let f = String(cfg.freigabe || "").trim();
  if (/^(\\\\|\/\/)/.test(f)) f = f.replace(/^(\\\\|\/\/)[^\\/]+[\\/]/, "");
  const fs = norm(f).split("/").filter(Boolean);
  const share = fs.shift() || "";
  const basis = [...fs, ...norm(cfg.basis).split("/")].filter(Boolean).join("/");
  return { share, basis, ablage: norm(cfg.ablage) };
}
const wurzel = (cfg) => { const t = teile(cfg); return [t.share, t.basis].filter(Boolean).join("/"); };
const full = (cfg, rel) => { const t = teile(cfg); return [t.share, t.basis, t.ablage, norm(rel)].filter(Boolean).join("/"); };
const strip = (cfg, p) => p.slice(full(cfg, "").length + 1);
const anzeige = (p) => `„${p}“`;
function smbFehler(e, was, p) {
  const code = e && (e.code || "");
  const grund = code === "EACCES" ? "Zugriff verweigert" : code === "ENOENT" ? "nicht vorhanden" : (e && e.message) || String(e);
  const err = new Error(`${was} ${anzeige(p)}: ${grund}`);
  err.code = code; err.cause = e;
  return err;
}
async function exists(c, p) { try { await c.stat(p); return true; } catch (e) { if (e.code === "ENOENT") return false; throw smbFehler(e, "Prüfen", p); } }
// Ordnerkette unterhalb des Basisverzeichnisses anlegen. Freigabe und Basisverzeichnis werden weder geprueft
// noch angelegt (dort genuegen Durchgangsrechte); vorhandene Ordner werden nur geprueft.
async function mkdirp(c, cfg, dir) {
  const root = wurzel(cfg);
  if (dir === root) return;
  if (!dir.startsWith(root + "/")) throw new Error("Pfad außerhalb des Basisverzeichnisses: " + dir);
  let cur = root;
  for (const p of dir.slice(root.length + 1).split("/")) {
    cur += "/" + p;
    if (await exists(c, cur)) continue;
    try { await c.mkdir(cur); } catch (e) {
      if (e.code === "EEXIST") continue;
      if (e.code === "ENOENT" && cur === root + "/" + p) throw new Error(`Basisverzeichnis nicht gefunden: ${anzeige(root)}`);
      const err = smbFehler(e, "Ordner anlegen", cur);
      if (e.code === "EACCES" && cur === root + "/" + p) err.message += ` – der SMB-Benutzer braucht Schreibrechte im Basisverzeichnis ${anzeige(root)}`;
      throw err;
    }
  }
}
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
// leer gewordene Ordner nach Verschieben/Löschen entfernen – nur unterhalb des Ablageverzeichnisses.
// SMB löscht einen Ordner nur, wenn er leer ist (sonst bleibt er unverändert bestehen); readdir ist mit Samba nicht zuverlässig.
async function leereOrdner(c, cfg, dir) {
  const stop = full(cfg, "");
  while (dir.startsWith(stop + "/")) {
    try { await c.rmdir(dir); } catch (_) { return; }
    if (await exists(c, dir).catch(() => true)) return; // nicht leer
    dir = path.dirname(dir);
  }
}
async function put(cfg, rel, buf) {
  const hash = sha256(buf);
  return withClient(cfg, async (c) => {
    const target = full(cfg, rel);
    await mkdirp(c, cfg, path.dirname(target));
    const fn = await freeName(c, target, hash);
    if (!fn.existing) {
      const tmp = path.join(path.dirname(target), `.sc-tmp-${process.pid}-${Date.now()}`);
      try { await c.writeFile(tmp, buf); } catch (e) { throw smbFehler(e, "Datei schreiben", tmp); }
      try { await c.rename(tmp, fn.path); } catch (e) { throw smbFehler(e, "Datei umbenennen", fn.path); }
      if (sha256(await c.readFile(fn.path)) !== hash) throw new Error("Prüfsumme nach Ablage abweichend: " + fn.path);
    }
    return { pfad: strip(cfg, fn.path), hash, vorhanden: fn.existing };
  });
}
async function move(cfg, fromRel, toRel, hash, bufFallback) {
  return withClient(cfg, async (c) => {
    const from = full(cfg, fromRel), target = full(cfg, toRel);
    if (from === target) return { pfad: fromRel, hash };
    await mkdirp(c, cfg, path.dirname(target));
    const fn = await freeName(c, target, hash);
    if (!(await exists(c, from))) {
      if (fn.existing) return { pfad: strip(cfg, fn.path), hash };
      if (!bufFallback) throw new Error("Quelldatei fehlt in der Ablage: " + fromRel);
      await c.writeFile(fn.path, bufFallback);
    } else if (fn.existing) { await c.rm(from); await leereOrdner(c, cfg, path.dirname(from)); return { pfad: strip(cfg, fn.path), hash }; }
    else { try { await c.rename(from, fn.path); } catch (e) { throw smbFehler(e, "Verschieben nach", fn.path); } }
    if (hash && sha256(await c.readFile(fn.path)) !== hash) throw new Error("Prüfsumme nach Verschieben abweichend: " + fn.path);
    await leereOrdner(c, cfg, path.dirname(from));
    return { pfad: strip(cfg, fn.path), hash };
  });
}
// Datei löschen – nur wenn der Inhalt der erwarteten Prüfsumme entspricht (Schutz vor dem Löschen einer falschen Datei)
async function remove(cfg, rel, hash) {
  if (!hash) throw new Error("Löschen nur mit Prüfsumme");
  return withClient(cfg, async (c) => {
    const p = full(cfg, rel);
    if (!norm(rel) || !p.startsWith(full(cfg, "") + "/")) throw new Error("Pfad außerhalb der Ablage: " + rel);
    if (!(await exists(c, p))) return { pfad: rel, fehlt: true };
    if (sha256(await c.readFile(p)) !== hash) return { pfad: rel, abweichend: true };
    try { await c.rm(p); } catch (e) { throw smbFehler(e, "Datei löschen", p); }
    await leereOrdner(c, cfg, path.dirname(p));
    return { pfad: rel, geloescht: true };
  });
}
async function get(cfg, rel) { return withClient(cfg, (c) => c.readFile(full(cfg, rel))); }
// Verbindungstest Schritt fuer Schritt mit verstaendlicher Meldung
async function test(cfg) {
  return withClient(cfg, async (c) => {
    const t = teile(cfg), root = wurzel(cfg);
    if (!t.share) throw new Error("Freigabe fehlt");
    if (t.basis && !(await exists(c, root))) {
      // Diagnose: ab welcher Ebene fehlt der Pfad?
      const seg = t.basis.split("/");
      let cur = t.share, fehlt = root;
      for (const s of seg) { cur += "/" + s; let da = false; try { da = await exists(c, cur); } catch (_) { da = true; } if (!da) { fehlt = cur; break; } }
      let hinweis = "";
      const j = seg.findIndex((x) => x.toLowerCase() === t.share.toLowerCase());
      if (fehlt === t.share + "/" + seg[0] && j >= 0 && j < seg.length - 1)
        hinweis = ` Das Basisverzeichnis wird innerhalb der Freigabe angegeben, nicht als Pfad auf dem Server – vermutlich „${seg.slice(j + 1).join("/")}“.`;
      throw new Error(`Basisverzeichnis nicht gefunden: ${anzeige(root)} (fehlt ab ${anzeige(fehlt)}).${hinweis}`);
    }
    const ablage = full(cfg, "");
    const dir = full(cfg, "_Verbindungstest");
    await mkdirp(c, cfg, dir);
    const p = `${dir}/test-${Date.now()}.txt`;
    try { await c.writeFile(p, Buffer.from("saltcorn-smb-ablage Verbindungstest")); } catch (e) { throw smbFehler(e, "Datei schreiben", p); }
    const ok = (await c.readFile(p)).toString().includes("Verbindungstest");
    try { await c.rm(p); } catch (e) { throw smbFehler(e, "Datei löschen", p); }
    try { await c.rmdir(dir); } catch (_) {}
    return { ok, ablage };
  });
}
module.exports = { remove, put, move, get, test, relPath, segment, teile, full };
