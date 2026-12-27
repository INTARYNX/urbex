// Jeu de donnees fixe de la comparaison a Splunk : 240 evenements sur la journee
// du 2026-12-20 (UTC). Meme sortie a chaque execution.
//   node compat/donnees.mjs > compat/donnees.jsonl
let graine = 42;
const alea = () => ((graine = (graine * 1103515245 + 12345) % 2147483648) / 2147483648);
const choix = (l) => l[Math.floor(alea() * l.length)];
const entier = (a, b) => a + Math.floor(alea() * (b - a + 1));
const debut = Date.UTC(2026, 11, 20) / 1000;

for (let i = 0; i < 240; i++) {
  const time = debut + i * 360 + 7 + (i % 10) / 10;
  const user = choix(['alice', 'bob', 'carol', 'dave']);
  const base = { time, index: 'splcompat' };
  const genre = i % 3;
  if (genre === 0) {
    console.log(JSON.stringify({ ...base, host: choix(['web-01', 'web-02']), source: '/var/log/web.log', sourcetype: 'compat:kv',
      event: `level=${choix(['info', 'info', 'warn', 'error'])} user=${user} action=${choix(['login', 'logout', 'buy'])} duration=${(alea() * 100).toFixed(2)} status=${choix([200, 200, 200, 404, 500])} msg="commande ${entier(1, 9)} ok" path=/shop/${choix(['cart', 'item', 'home'])}` }));
  } else if (genre === 1) {
    console.log(JSON.stringify({ ...base, host: 'api-01', source: 'api', sourcetype: 'compat:json',
      event: { level: choix(['INFO', 'ERROR']), user: { name: user, id: entier(1, 5) }, ms: entier(5, 900), tags: ['x', choix(['y', 'z'])], ok: alea() < 0.8, ...(i % 4 ? {} : { note: 'rare' }) } }));
  } else {
    console.log(JSON.stringify({ ...base, host: choix(['db-01', 'db-02']), source: '/var/log/db.log', sourcetype: 'compat:texte',
      event: `${choix(['Accepted', 'Failed'])} password for ${user} from 10.0.${entier(0, 3)}.${entier(1, 20)} port ${entier(1000, 9999)} ssh2` }));
  }
}
