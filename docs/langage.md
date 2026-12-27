# UPL, le langage de requête

UPL (*Urbex Pipeline Language*) enchaîne des commandes séparées par `|` : chacune
reçoit les lignes de la précédente. Il est compatible avec le SPL, le langage de
Splunk, et n'y ajoute rien.

Toutes les recherches passent par le
module `urbex-core/src/langage/` : API, recherches planifiées, ligne de
commande et serveur MCP. Il vise les réponses de Splunk : mêmes lignes, mêmes
colonnes dans le même ordre, mêmes arrondis, mêmes refus.

## Comment c'est mesuré

Le dossier `compat/` contient :

| Fichier | Contenu |
|---|---|
| `donnees.jsonl` | 240 événements synthétiques, sur une journée |
| `corpus.txt` | 961 recherches |
| `reference.json` | la réponse de Splunk 10.9.0.3 à chacune ; **hors du dépôt**, à produire localement |
| `ecarts.txt` | les 11 recherches dont l'écart est connu, avec la raison |
| `enregistrer.mjs` | rejoue le corpus sur un Splunk et met `reference.json` à jour |

`cargo test -p urbex-core --test comparaison_splunk` rejoue le corpus sans
Splunk, à partir de `reference.json`. Si ce fichier manque, le test passe sans
rien comparer. Sinon il échoue si une recherche hors de `ecarts.txt` diffère, ou si un écart
listé a disparu. `COMPAT_RAPPORT=rapport.txt` écrit le détail.

950 réponses sur 961 sont identiques. Ce score est obtenu après correction :
sur des recherches que le moteur n'avait jamais vues, le premier passage a
donné 283 sur 316, puis 135 sur 141 après une première série de corrections.
Une recherche courante a donc de bonnes chances d'être exacte, sans garantie.

Pour produire `reference.json` la première fois, il faut un Splunk et son jeton
HEC : `SPLUNK_PASSWORD=... SPLUNK_HEC_TOKEN=... node compat/enregistrer.mjs
--charger`. L'option crée l'index `splcompat` et y charge les données.

Pour ajouter un cas, l'écrire dans `corpus.txt` puis lancer
`SPLUNK_PASSWORD=... node compat/enregistrer.mjs` : seules les recherches
nouvelles sont jouées.

Les différences suivantes ne sont pas comptées comme des écarts :

- les champs internes de Splunk (`_cd`, `_bkt`, `punct`, `splunk_server`…) ;
- le texte des messages d'erreur : seul le refus est comparé ;
- les moyennes et écarts-types, comparés à 10⁻⁹ près ;
- les champs extraits d'une recherche d'événements : Splunk ne rend que ceux
  que la recherche cite, urbex les rend tous.

## Commandes

Prises en charge : `abstract` `accum` `addcoltotals` `addinfo` `addtotals`
`append` `appendcols` `appendpipe` `autoregress` `bin` (`bucket`,
`discretize`) `chart` `collect` `contingency` `convert` `correlate` `datamodel` `dedup`
`delta` `eval` `eventcount` `eventstats` `extract` (`kv`) `fieldformat`
`fields` `fieldsummary` `filldown` `fillnull` `foreach` `format` `gentimes`
`head` `highlight` `iconify` `inputlookup` `join` `loadjob` `lookup` `makecontinuous`
`makemv` `makeresults` `map` `metadata` `multikv` `multisearch` `mvcombine`
`mvexpand` `nomv` `outlier` `outputlookup` `rangemap` `rare` `regex` `rename`
`replace` `rest` `return` `reverse` `rex` `savedsearch` `search` `selfjoin` `set` `sort` `spath`
`stats` `strcat` `streamstats` `table` `tags` `tail` `timechart` `timewrap`
`top` `transaction` `transpose` `trendline` `tstats` `union` `untable` `where`
`xmlkv` `xyseries`.

Vérifiées par des tests locaux, et non contre Splunk : `lookup`,
`inputlookup`, `outputlookup`, `collect`. Écrites d'après la documentation,
sans cas dans le corpus : `xmlkv`, `highlight`, `abstract`.

Particularités :

- `sistats`, `sichart`, `sitimechart`, `sitop`, `sirare` et `tstats
  prestats=t` laissent passer les événements. La commande finale donne le bon
  résultat, mais les champs intermédiaires `psrsvd_*` n'existent pas.
- `tstats` et `metadata` lisent les événements au lieu de résumés.
- `highlight`, `iconify` et `abstract` ne changent rien aux données.
- `datamodel`, `from datamodel:` et `tstats … from datamodel=` lisent les modèles de
  Splunk et nomment les champs `Racine.Fils.champ`. Leur comportement a été relevé
  sur Splunk avec deux modèles d'essai, hors du corpus. Il n'y a pas d'accélération.
- `tags` et les champs `tag`, `tag::<champ>` et `eventtype` suivent aussi des relevés
  hors du corpus.

Absentes, avec une erreur explicite : `cluster`, `anomalydetection`, `kmeans`,
`predict`, `iplocation`, `geostats`, `erex`, `xpath`, `sendemail`, `dbinspect`,
`mstats`, et les autres commandes rares.

## Macros et recherches réutilisées

- `` `nom` `` et `` `nom(a, b)` `` sont remplacés par la définition de `macros.conf`
  avant l'analyse : arguments `$x$`, `validation`, `iseval`, macros imbriquées jusqu'à
  100 niveaux. Une macro se crée aussi par l'API (`data/macros`).
- `savedsearch <nom> [champ=valeur]` joue une recherche sauvegardée et remplace ses
  `$champ$`. Sa période (`dispatch.*`) sert quand la recherche appelante n'en donne pas.
- `loadjob <sid>` relit un job présent ; `loadjob savedsearch="compte:app:nom"` relit la
  dernière exécution **planifiée**, comme chez Splunk.
- `rest <route>` lit l'API avec les droits du compte, sur le search head seul : ses
  indexeurs ne sont pas interrogés. `rest … search="title=…"` filtre, alors que Splunk
  ne rend rien.

Le serveur MCP et la ligne de commande développent les macros. `rest` et `loadjob`
demandent le serveur, et `savedsearch` n'existe pas dans le serveur MCP.

## À savoir

- Sans `index=`, la recherche se limite aux index par défaut du rôle
  (`srchIndexesDefault`). `index=*` exclut les index internes.
- `srchFilter` restreint toutes les lectures du rôle, sauf `eventcount`, comme chez
  Splunk.
- L'API exige la commande : `search index=main`. La ligne de commande, les recherches
  sauvegardées et le serveur MCP ajoutent `search` quand il manque.
- L'extraction automatique respecte les blocs : `[a=1, b=2]` donne `b=2`, et
  `k=[x y]` donne `k=[x y]`.
- Les dates sont calculées en UTC.
- `stats`, `chart`, `timechart`, `top`, `rare`, `tstats`, `head`, `tail`, `dedup` et `sort`
  juste après la recherche, ou après des commandes qui traitent une ligne à la fois,
  n'ont pas de limite de volume. Les autres (`eventstats`, `transaction`, `join`,
  `sort 0`…) reçoivent au plus les 500 000 lignes les plus récentes ; au-delà, le job
  porte un message `WARN` et son résultat est partiel. Un data model a la même limite.
- En recherche distribuée, le search head demande aux indexeurs leurs événements pour la
  période, les index et les mots cherchés, puis calcule.
