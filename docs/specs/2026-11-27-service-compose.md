# service_compose : lire le compose.yaml tel qu'il est écrit

Date : 2026-11-27. Demandé et validé par l'opérateur.

## Pourquoi

`service_update` remplace le compose ENTIER, mais aucun outil ne le donnait :
`service_read` n'en renvoie qu'un résumé (une liste blanche de champs, sans
commentaires, sans `command`, ni `labels`, ni la définition des réseaux…).
Jusqu'au 2026-11-27, un agent lisait le fichier depuis le shell d'`opxyz`.
Depuis que l'opérateur n'est plus dans les groupes `svc_*`, il ne le peut plus,
et aucun agent ne peut préparer un `service_update` fidèle (cas de la todo #45).

## Ce qu'on construit

- **Nouvel outil `service_compose(service)`** (lecture, `READ`) : le
  `compose.yaml` du service, texte exact, commentaires et ordre compris, sans
  aucun masquage.
- **`service_read` ne renvoie plus la clé `compose`.** Il garde le descripteur
  (`service.yaml`). `service_list` garde son image et ses ports (le résumé reste
  utilisé en interne).
- **`service_update`** : sa description dit de partir du texte de
  `service_compose`, de le modifier et de le renvoyer entier. Rien d'autre ne
  change : le plan est recalculé contre le disque par clixz, et son diff montre
  à l'opérateur exactement ce qui change.

## Pourquoi pas de masquage (décision de l'opérateur)

Règle pilier de l'hôte (`/srv/docs/conventions/compose.md`) : toutes les
variables importantes sont dans le `.env` du service. Une valeur écrite dans un
compose, hors du `.env`, est sans importance ou une valeur par défaut : elle
peut sortir. Les `.env` restent hors d'atteinte du MCP : `root:docker 0640`
(`config.yaml`, `rules.env`), et le conteneur `mcp-clixz` (`nobody` + groupes
`svc_*`) n'est pas dans le groupe `docker`.

C'est la seule différence avec le résumé de `service_read`, qui cachait les
valeurs d'`environment`, `command` et `entrypoint` : ce résumé disparaît de la
sortie.

## Approches (sur l'aller-retour vers service_update)

- Texte brut, sans masquage (retenue, décision de l'opérateur ci-dessus) :
  l'aller-retour est exact, rien à restaurer ni à refuser.
- Valeurs masquées et refus du marqueur par `service_update` (choisie d'abord,
  abandonnée) : bloquait tout compose avec un `environment:` pour un risque que
  la règle pilier écarte déjà.
- Valeurs masquées et restaurées par le MCP (écartée) : code délicat sur un
  chemin d'écriture, mauvaise restauration si une clé est renommée.

## Décisions du builder

- **Bornes** (règle 7 du CLAUDE.md de clixz) : 256 Kio au plus, sinon refus
  sans contenu ; caractères de contrôle retirés, sauf `\n` et `\t`. Un fichier
  qui n'est pas en UTF-8 est refusé.
- **Résolution du service** : `r.resolve()` existant, comme `service_read` ;
  l'appelant ne donne jamais de chemin. Trouvé en préparant le plan :
  `resolve("c/s")` construisait `root / c / s` à partir du nom (`apps/../x`,
  `/apps/x` et une catégorie non configurée passaient), et
  `list_service_paths(category)` listait `root / category` pour toute chaîne
  (`service_list(category="..")`). Les deux ne rendent plus que des services
  découverts dans une catégorie configurée. Le fichier lu est
  `<service>/compose.yaml`, et un lien symbolique est refusé (comme les plans de
  clixz, qui ne suivent pas un lien : le texte montré doit être celui qu'un plan
  remplacerait).
- **Compose absent** : `{"present": false}`.
- Le texte est renvoyé tel qu'il est, même si ce n'est pas du YAML valide :
  c'est justement ce qu'on veut pouvoir corriger.
- Descriptions des outils, `INSTRUCTIONS` et README mis à jour :
  `service_read` → descripteur, `service_compose` → le fichier à modifier.

## Hors du périmètre

- Le texte brut de `service.yaml` (même trou pour `service_update`) : à faire
  ensuite si besoin.

## Tests (refus compris, règle 8)

Texte rendu octet pour octet (commentaires, `command`, `environment`) ; service
inconnu ; compose absent ; lien symbolique refusé ; fichier trop gros refusé
sans contenu ; caractères de contrôle retirés ; non-UTF-8 refusé ;
`service_read` sans clé `compose` ; `service_list` garde image et ports.
