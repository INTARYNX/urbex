// Enregistre les reponses d'un vrai Splunk au corpus, comme reference.
//   SPLUNK_PASSWORD=... node compat/enregistrer.mjs [--charger] [--seulement=motif]
// --charger cree l'index splcompat et y envoie compat/donnees.jsonl (jeton
// HEC dans SPLUNK_HEC_TOKEN). A ne faire qu'une fois.
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { request } from 'node:https';

const ici = (f) => new URL(f, import.meta.url);
const HOTE = process.env.SPLUNK_HOST ?? 'localhost';
const auth = 'Basic ' + Buffer.from(`admin:${process.env.SPLUNK_PASSWORD}`).toString('base64');
const DEBUT = 1797724800; // 2026-12-20T00:00:00Z

function appel(port, methode, chemin, corps, autorisation = auth) {
  return new Promise((ok, ko) => {
    const r = request({ host: HOTE, port, method: methode, path: chemin, rejectUnauthorized: false,
      headers: { Authorization: autorisation, 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(corps) } }, (rep) => {
      let t = '';
      rep.setEncoding('utf8').on('data', (c) => (t += c)).on('end', () => ok({ code: rep.statusCode, t }));
    });
    r.on('error', ko);
    r.end(corps);
  });
}

/** Une requete par ligne ; un guillemet ouvert se poursuit sur la suivante. */
export function corpus(texte) {
  const requetes = [];
  let cours = '';
  for (const l of texte.split(/\r?\n/)) {
    if (!cours && (!l.trim() || l.startsWith('#'))) continue;
    cours += (cours ? '\n' : '') + l;
    if ((cours.replace(/\\./g, '').match(/"/g) ?? []).length % 2 === 0) { requetes.push(cours); cours = ''; }
  }
  return requetes;
}

if (process.argv.includes('--charger')) {
  await appel(8089, 'POST', '/services/data/indexes', 'name=splcompat');
  const r = await appel(8088, 'POST', '/services/collector/event', readFileSync(ici('donnees.jsonl'), 'utf8'), `Splunk ${process.env.SPLUNK_HEC_TOKEN}`);
  console.log('HEC', r.code, r.t);
  await new Promise((f) => setTimeout(f, 8000));
}

const motif = process.argv.find((a) => a.startsWith('--seulement='))?.slice(12);
const fichier = ici('reference.json');
const reference = existsSync(fichier) ? JSON.parse(readFileSync(fichier, 'utf8')) : {};
const requetes = corpus(readFileSync(ici('corpus.txt'), 'utf8'));
const afaire = requetes.filter((q) => (motif ? q.includes(motif) : !reference[q]));
for (const q of Object.keys(reference)) if (!requetes.includes(q)) delete reference[q];

async function une(q) {
  const { code, t } = await appel(8089, 'POST', '/services/search/jobs', String(new URLSearchParams({
    search: q.startsWith('|') ? q : `search ${q}`, exec_mode: 'oneshot', output_mode: 'json', count: '0',
    earliest_time: String(DEBUT), latest_time: String(DEBUT + 86400) })));
  let d = {};
  try { d = JSON.parse(t); } catch { /* reponse vide */ }
  const erreur = (d.messages ?? []).find((m) => /ERROR|FATAL/.test(m.type))?.text;
  reference[q] = erreur && !d.results?.length ? { erreur } : { champs: (d.fields ?? []).map((f) => f.name), lignes: d.results ?? [] };
  if (code >= 400 && !erreur) console.log(code, q, t.slice(0, 200));
}
const file = [...afaire];
await Promise.all(Array.from({ length: 4 }, async () => { while (file.length) await une(file.shift()); }));
const trie = Object.fromEntries(requetes.map((q) => [q, reference[q]]));
writeFileSync(fichier, JSON.stringify(trie, null, 1) + '\n');
console.log(`${afaire.length} requetes jouees, ${requetes.length} au total, ${Object.values(trie).filter((r) => r.erreur).length} en erreur.`);
