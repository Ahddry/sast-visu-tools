# Suivi des vulnérabilités

`copper upload` enregistre un rapport, via l'API ou directement dans MongoDB, et suit chaque vulnérabilité d'un projet d'un scan à l'autre. Les règles sont dans [tracking.py](../src/copper/tracking.py), sans dépendance à la base, pour que la future API puisse les reprendre.

## Projet et branche

Un nom de projet contient des lettres (accents français compris), des chiffres, `.`, `_` et `-`, commence par une lettre ou un chiffre et fait 100 caractères au plus. Il est normalisé en Unicode NFC.

Un projet suit une seule branche d'un code. C'est celle du premier rapport envoyé qui en indique une, modifiable avec `--track-branch`.

Un scan est enregistré **sans modifier les vulnérabilités** quand :

- il vient d'une autre branche, ou n'indique pas de branche alors que le projet en suit une ;
- il est plus ancien que le dernier scan pris en compte.

Pour suivre une seconde branche, créer un second projet. Les qualifications ne sont pas partagées.

## Statut et qualification

| Champ | Valeurs | Écrit par |
|---|---|---|
| `status` | `open`, `fixed` | Les envois de scans |
| `qualification` | `to_qualify`, `to_remediate`, `false_positive`, `accepted_risk` | Les personnes, via l'API |
| `severity_override` | `null` ou une sévérité | Idem |
| `comments` | Liste | Idem |

Un envoi n'écrit jamais les trois derniers champs après la création du document. Une vulnérabilité corrigée puis réapparue repasse à `open` et garde sa qualification.

Tant que l'API n'existe pas, tout reste en `to_qualify`. La qualification n'a aucun effet sur `copper gate`, qui lit le rapport et non la base.

## Quand une vulnérabilité est-elle corrigée ?

Elle est absente du scan, **et** :

1. le scan vient du même outil (Opengrep et Semgrep comptent pour un seul) ;
2. son jeu de règles a été utilisé ;
3. son fichier a été analysé, sans erreur.

Un fichier supprimé n'est plus analysé : avec `--source`, la commande constate sa disparition et ferme ses vulnérabilités.

### Limites

- Un rapport **SARIF** ne liste pas les fichiers analysés. La condition 3 se réduit à l'absence d'erreur : le scan est supposé couvrir tout le projet. Un scan partiel envoyé en SARIF ferme à tort des vulnérabilités.
- Un SARIF ne dit pas non plus quels jeux de règles ont été utilisés : il ne ferme pas les vulnérabilités venant d'un jeu nommé. Pour le résultat de `copper sast`, envoyer le JSON.
- Un fichier renommé donne une vulnérabilité corrigée et une nouvelle.
- Une vulnérabilité sans fingerprint reste dans le scan mais n'est pas suivie.

## Dépendances

Un même projet suit le code et les dépendances, avec les mêmes statuts, qualifications et règles de branche. Les deux ont leur propre date de dernier scan : un scan de dépendances récent ne rend pas un scan de code « plus ancien ».

Une entrée correspond à **un paquet et une vulnérabilité**, sans la version (la CVE quand elle existe). Les versions concernées sont listées dans `versions`. Une montée de version qui ne corrige rien garde la même entrée et sa qualification.

### Quand est-elle corrigée ?

Elle est absente d'un scan plus récent de la branche suivie, **quel que soit le moteur**, à condition que quelque chose ait été vérifié :

- le scan ne signale aucune erreur ;
- le SBOM envoyé n'est pas vide ;
- pour un rapport brut envoyé sans SBOM, il contient au moins un résultat.

Limites : un moteur à la base moins complète, ou un générateur de SBOM qui ne voit pas un paquet, ferme à tort. Changer de générateur peut ainsi fermer les vulnérabilités d'une bibliothèque copiée dans le code, que Syft ne détecte pas.

Un scanner sans données EPSS ou KEV n'efface pas celles déjà connues.

### Inventaire

Avec `--sbom`, la liste des composants (nom, version, purl, licences) du dernier scan pris en compte remplace la précédente. Elle répond à « quels projets utilisent ce paquet ? » :

```js
db.inventories.find({"components.purl": /^pkg:npm\/next@/}, {project: 1})
```

Le SBOM complet n'est pas stocké (graphe et métadonnées) : le conserver comme artefact de CI.

## Collections

| Collection | Clé unique | Contenu |
|---|---|---|
| `projects` | `name` | `tracked_branch`, `last_tracked_at`, `last_sca_tracked_at`, verrou |
| `scans` | `project`, `report_id` | `kind` (`sast` ou `sca`), `branch`, `received_at`, `summary`, `report` (format natif, complet) |
| `findings` | `project`, `fingerprint` | `status`, champs humains, `tool`, `rule_id`, `rule_set`, `title`, `severity`, `path`, `start_line`, `suppressed`, `first_seen`, `last_seen`, `fixed`, `history` |
| `vulnerabilities` | `project`, `fingerprint` | Comme `findings`, avec `vulnerability_id`, `package`, `name`, `versions`, `fixed_versions`, `direct`, `kev`, `epss` |
| `inventories` | `project` | `report_id`, `at`, `components` |

`first_seen`, `last_seen` et `fixed` valent `{report_id, at}`. `history` contient `{kind, report_id, at}`, avec `kind` parmi `detected`, `fixed`, `reopened`. Les compteurs ne sont pas stockés.

Les envois d'un même projet sont sérialisés par un verrou posé sur son document, sans replica set ni transaction. Un verrou abandonné expire après 5 minutes. Un envoi interrompu se relance tel quel ; ses compteurs peuvent alors compter en « toujours ouvertes » les vulnérabilités déjà écrites.

Un rapport dépassant la limite de 16 Mo par document de MongoDB est refusé.

## API

Le contrat est [api/openapi.json](api/openapi.json) (OpenAPI 3.1). L'API elle-même n'est pas écrite.

### Authentification

| Appelant | Moyen |
|---|---|
| CI | Clé API d'un projet, affichée une seule fois. Le serveur n'en stocke que l'empreinte ; elle expire (date obligatoire) et se révoque |
| Personne | Jeton d'accès OpenID Connect (code d'autorisation avec PKCE) |

### Accès

Les droits sont donnés projet par projet. La personne qui crée un projet en est **propriétaire** et la seule à y accéder, jusqu'à ce qu'elle en invite d'autres.

| Rôle sur le projet | Droits |
|---|---|
| Clé de CI | Envoyer un scan (code ou dépendances), lire les chemins ouverts |
| Membre | Lire, qualifier, commenter |
| Propriétaire | En plus : membres et leur rôle, branche suivie, clés |

La recherche d'un paquet (`GET /components`) ne porte que sur les projets auxquels la personne a accès.

Un projet auquel on n'a pas accès répond `404`, pour ne pas révéler son existence. Il peut y avoir plusieurs propriétaires, et le dernier ne peut pas être retiré. L'auteur d'un changement vient de l'authentification, jamais du corps de la requête.

Ce modèle est un point de départ. Restent à définir : le fournisseur d'identité, et qui reprend un projet dont le seul propriétaire est parti. Plus tard, les jetons OIDC de GitHub Actions ou GitLab CI pourront remplacer la clé stockée en CI, sans changer le client.

En accès MongoDB direct, **rien de cela ne s'applique** : quiconque a l'URI lit et écrit tous les projets.

### Règles que le serveur doit appliquer

Celles de ce document, avec les précisions suivantes. Les [cas de test](api/tracking-cases.json) donnent, pour une suite d'envois à un projet, les compteurs et les statuts attendus : le serveur doit les reproduire, quel que soit son langage. Les tests de `copper` les rejouent.

1. Le fingerprint est celui du rapport, le serveur ne le recalcule pas. Deux résultats de même fingerprint comptent pour un.
2. La branche est `branch` de la requête, sinon `source.branch` du rapport. Un projet sans branche suivie prend celle du premier rapport qui en indique une.
3. La date d'un scan est `scan.started_at`, sinon la date de réception. Une date illisible (hors ISO 8601) fait refuser le rapport avant tout enregistrement.
4. Un fichier de `missing_paths` est supprimé : ses vulnérabilités se ferment si l'outil et le jeu de règles correspondent. La valeur `(no location)` ne désigne jamais un fichier.
5. Quand `files_listed` est faux, la condition sur les fichiers analysés ne s'applique pas.
6. Un `report_id` déjà reçu ne change rien : réponse `200` avec le résumé d'origine.
7. Pour un scan non pris en compte, le résumé décrit ce qu'il aurait changé.
8. Les envois d'un même projet sont traités l'un après l'autre.

Pour un rapport de dépendances (`report.kind` vaut `sca`) :

9. Les résultats de même fingerprint (plusieurs versions d'un paquet) forment une seule entrée.
10. Quelque chose a été vérifié si `components` n'est pas vide ; si `components` est absent, si le rapport a un `sbom_tool` ou au moins un résultat. `components: []` (SBOM vide) n'est pas la même chose que `components` absent.
11. Une entrée absente du scan est fermée, quel que soit le moteur, si quelque chose a été vérifié et que `scan.errors` est vide.
12. L'inventaire n'est remplacé que par un scan pris en compte dont `components` n'est pas vide.
13. La date du dernier scan pris en compte est distincte pour le code et pour les dépendances.
