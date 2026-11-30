"use strict";
// saltcorn-smb-ablage: Dateien aus Saltcorn-Dateifeldern strukturiert auf einer SMB-Freigabe ablegen.
// Allgemein verwendbar: Aktion "smb_ablegen" fuer beliebige Tabellen (Trigger oder Schaltflaeche).
const Workflow = require("@saltcorn/data/models/workflow");
const Form = require("@saltcorn/data/models/form");
const File = require("@saltcorn/data/models/file");
const { eval_expression } = require("@saltcorn/data/models/expression");
const smb = require("./lib/smb");
const { encrypt } = require("./lib/geheim");

let CFG = {};

const configuration_workflow = () => new Workflow({
  onDone: (ctx) => {
    const out = { ...ctx };
    if (out.passwort) out.passwort_enc = encrypt(out.passwort);
    delete out.passwort;
    return out;
  },
  steps: [{
    name: "Verbindung",
    form: () => new Form({
      labelCols: 3,
      blurb: "SMB-3-Verbindung zum Dateiserver. Ablagepfad: Freigabe / Basisverzeichnis (muss vorhanden sein) / Ablageverzeichnis (wird angelegt) / Ordnerstruktur der Anwendung. Schreibrechte sind nur ab dem Basisverzeichnis nötig. Das Passwort wird verschlüsselt gespeichert; leer lassen, um das bisherige zu behalten.",
      fields: [
        { name: "host", label: "Server", type: "String", required: true, sublabel: "Name oder IP des Dateiservers" },
        { name: "port", label: "Port", type: "Integer", default: 445 },
        { name: "domain", label: "Domäne", type: "String" },
        { name: "benutzer", label: "Benutzer", type: "String", required: true },
        { name: "passwort", label: "Passwort", type: "String", fieldview: "password", sublabel: "nur bei Änderung eingeben" },
        { name: "freigabe", label: "Freigabe", type: "String", required: true, sublabel: "Name der SMB-Freigabe, z. B. buero (auch \\\\server\\buero möglich)" },
        { name: "basis", label: "Basisverzeichnis", type: "String", sublabel: "optional, vorhandenes Verzeichnis innerhalb der Freigabe, beliebig tief, z. B. dynamic/buero/organisation – wird nicht angelegt" },
        { name: "ablage", label: "Ablageverzeichnis", type: "String", sublabel: "optional, wird unterhalb des Basisverzeichnisses bei Bedarf angelegt, z. B. Rechnungseingang" },
        { name: "signierung", label: "Signierung", type: "String", attributes: { options: "required,optional,disabled" }, default: "required" },
        { name: "verschluesselung", label: "Verschlüsselung", type: "String", attributes: { options: "required,optional,disabled" }, default: "required" },
      ],
    }),
  }],
});

const fieldOpts = (table, pred) => (table ? table.getFields().filter(pred).map((f) => f.name) : []);
async function readFile(ref) {
  const f = await File.findOne(ref);
  if (!f) throw new Error("Datei nicht im Saltcorn-Dateispeicher: " + ref);
  return f.get_contents();
}
// Ablage eines Datensatzes; liefert {pfad, hash} oder wirft
async function ablegen({ table, row, cfg, user }) {
  const c = cfg;
  const r = (await table.getRow({ [table.pk_name]: row[table.pk_name] })) || row;
  if (c.bedingung && !eval_expression(c.bedingung, r, user, "smb_ablegen Bedingung")) return { uebersprungen: true };
  const ref = r[c.datei_feld];
  if (!ref) return { uebersprungen: true };
  const ordner = c.ordner_formel ? eval_expression(c.ordner_formel, r, user, "smb_ablegen Ordner") : r[c.ordner_feld];
  const name = c.name_formel ? eval_expression(c.name_formel, r, user, "smb_ablegen Name") : r[c.name_feld];
  if (!ordner || !name) throw new Error("Zielordner oder Dateiname leer");
  const ziel = smb.relPath(ordner, name);
  const bisher = r[c.pfad_feld];
  if (bisher && bisher === ziel) return { pfad: ziel, unveraendert: true };
  const buf = await readFile(ref);
  const res = bisher ? await smb.move(CFG, bisher, ziel, require("./lib/geheim").sha256(buf), buf) : await smb.put(CFG, ziel, buf);
  const upd = { [c.pfad_feld]: res.pfad };
  if (c.hash_feld) upd[c.hash_feld] = res.hash;
  if (c.zeit_feld) upd[c.zeit_feld] = new Date();
  if (c.fehler_feld) upd[c.fehler_feld] = null;
  await table.updateRow(upd, r[table.pk_name], undefined, true);
  return res;
}

const actions = {
  smb_ablegen: {
    description: "Datei eines Dateifelds auf der SMB-Freigabe ablegen bzw. bei geändertem Zielpfad verschieben (nie überschreiben)",
    requireRow: true,
    configFields: async ({ table }) => [
      { name: "datei_feld", label: "Dateifeld", type: "String", required: true, attributes: { options: fieldOpts(table, (f) => f.type === "File") } },
      { name: "ordner_feld", label: "Feld Zielordner", type: "String", attributes: { options: fieldOpts(table, (f) => f.type?.name === "String") }, sublabel: "relativer Ordner, z. B. ALPHA/2026/03" },
      { name: "ordner_formel", label: "oder Formel Zielordner", type: "String", sublabel: "statt Feld, z. B. `${firma}/${jahr}`" },
      { name: "name_feld", label: "Feld Dateiname", type: "String", attributes: { options: fieldOpts(table, (f) => f.type?.name === "String") } },
      { name: "name_formel", label: "oder Formel Dateiname", type: "String" },
      { name: "pfad_feld", label: "Ergebnisfeld Ablagepfad", type: "String", required: true, attributes: { options: fieldOpts(table, (f) => f.type?.name === "String") }, sublabel: "speichert den tatsächlichen Pfad; Grundlage für späteres Verschieben" },
      { name: "hash_feld", label: "Ergebnisfeld Prüfsumme (optional)", type: "String", attributes: { options: ["", ...fieldOpts(table, (f) => f.type?.name === "String")] } },
      { name: "zeit_feld", label: "Ergebnisfeld Ablagezeit (optional)", type: "String", attributes: { options: ["", ...fieldOpts(table, (f) => f.type?.name === "Date")] } },
      { name: "fehler_feld", label: "Ergebnisfeld Fehler (optional)", type: "String", attributes: { options: ["", ...fieldOpts(table, (f) => f.type?.name === "String")] } },
      { name: "bedingung", label: "Bedingung (optional)", type: "String", sublabel: "Formel, z. B. status !== 'Klärung'" },
    ],
    run: async ({ table, row, configuration, user }) => {
      try {
        const r = await ablegen({ table, row, cfg: configuration, user });
        return r.pfad && !r.unveraendert ? { notify: "Abgelegt: " + r.pfad } : undefined;
      } catch (e) {
        if (configuration.fehler_feld && row && row[table.pk_name]) await table.updateRow({ [configuration.fehler_feld]: String(e.message).slice(0, 500) }, row[table.pk_name], undefined, true);
        return { error: "SMB-Ablage: " + e.message };
      }
    },
  },
  smb_verbindung_testen: {
    description: "Schreib-/Lesetest auf der konfigurierten SMB-Freigabe",
    configFields: [],
    run: async () => {
      try { const r = await smb.test(CFG); return { notify: `SMB-Verbindung in Ordnung, Ablage in ${CFG.host}/${r.ablage}` }; }
      catch (e) { return { error: "SMB-Test fehlgeschlagen: " + e.message }; }
    },
  },
};

// Programmierschnittstelle fuer andere Plugins: require ueber getState().plugins
const api = {
  ablegen: (args) => ablegen({ ...args, cfg: args.cfg }),
  put: (rel, buf) => smb.put(CFG, rel, buf),
  move: (a, b, hash, buf) => smb.move(CFG, a, b, hash, buf),
  get: (rel) => smb.get(CFG, rel),
  remove: (rel, hash) => smb.remove(CFG, rel, hash), // löscht nur bei passender Prüfsumme
  test: () => smb.test(CFG),
  relPath: smb.relPath,
  konfiguriert: () => !!(CFG.host && CFG.freigabe && CFG.benutzer),
};

module.exports = {
  sc_plugin_api_version: 1,
  plugin_name: "saltcorn-smb-ablage",
  configuration_workflow,
  actions: (cfg) => { if (cfg) CFG = cfg; return actions; },
  api,
  onLoad: async (cfg) => { CFG = cfg || {}; },
};
