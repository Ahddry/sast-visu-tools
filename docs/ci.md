# copper dans une CI

| Plateforme | Modèle | État |
|---|---|---|
| GitHub Actions | [templates/github/copper.yml](../templates/github/copper.yml) | validé sur un projet de test |
| GitLab CI | [templates/gitlab/copper.gitlab-ci.yml](../templates/gitlab/copper.gitlab-ci.yml) | **jamais exécuté** |
| Jenkins | [templates/jenkins/Jenkinsfile](../templates/jenkins/Jenkinsfile) | **jamais exécuté** |

Prenez les modèles sur la branche `main` : les digests des images y sont mis à jour après chaque publication.

## Ce que font les modèles

Deux jobs indépendants, `sast` et `sca` : scan, gate, envoi des résultats, conservation des rapports.

- **Gate** : informatif par défaut (`--max-high 0`, et `--max-kev 0` pour `sca`, sans `--enforce`). Les limites franchies sont affichées sans bloquer. Pour bloquer, ajoutez `--enforce` et adaptez les seuils ([README](../README.md#2-copper-gate)).
- **Envoi** : uniquement depuis la branche par défaut, même quand le gate échoue. Une pull request ne modifie donc jamais l'état suivi. Sans destination configurée, rien n'est envoyé et le job réussit.
- **Rapports** : ils contiennent des chemins, des extraits de code et des vulnérabilités. Toute personne qui lit les artefacts de la CI les lit aussi.
- **Déclenchement** : demandes de fusion, branche par défaut et chaque lundi. Une nouvelle vulnérabilité peut toucher un projet qui n'a pas changé.

## Accès aux images

Les images sont des packages privés de ghcr.io.

- **GitHub Actions** : pour chacun des packages `copper-sast` et `copper-sca` (profil > *Packages* > le package > *Package settings*), sous *Manage Actions access*, cliquez sur *Add repository*, choisissez le dépôt et le rôle *Read*. Sans cela, le job échoue au téléchargement de l'image.
- **GitLab CI** : variable `DOCKER_AUTH_CONFIG` avec un token GitHub limité à `read:packages`.
- **Jenkins** : identifiant `ghcr-read` de type utilisateur et mot de passe, avec le même genre de token.

Un token personnel donne accès à tous les packages lisibles par son propriétaire : donnez-lui une date d'expiration.

## GitHub Actions

Copiez le modèle dans `.github/workflows/copper.yml`. Remplacez `main` si la branche par défaut porte un autre nom.

Réglages facultatifs, dans *Settings > Secrets and variables > Actions* :

| Nom | Type | Rôle |
|---|---|---|
| `COPPER_API_URL` | variable | API de suivi |
| `COPPER_API_TOKEN` | secret | jeton de l'API |
| `COPPER_MONGODB_URI` | secret | base MongoDB, à la place de l'API |
| `COPPER_MONGODB_DATABASE` | variable | nom de la base (`copper` par défaut) |
| `COPPER_PROJECT` | variable | nom du projet (nom du dépôt par défaut) |
| `COPPER_BREAK_GLASS` | variable | brise-glace, voir ci-dessous |

Une pull request venant d'un fork ne reçoit pas les secrets et peut ne pas avoir accès aux images. N'utilisez pas `pull_request_target` pour contourner cette limite.

## Brise-glace

`COPPER_BREAK_GLASS` contient le motif. Quand un gate bloquant échoue et que la variable n'est pas vide, le job réussit et son journal affiche le motif. **N'importe quelle valeur active le contournement, y compris `false` ou `0`** : la variable doit être absente ou vide le reste du temps.

Il ne couvre pas un scan en échec ni un rapport illisible.

### GitHub Actions

Créez la variable de dépôt `COPPER_BREAK_GLASS`, relancez le job, puis **supprimez-la** : elle s'applique à toutes les exécutions tant qu'elle existe. Le motif apparaît dans le résumé de l'exécution.

Limites :
- tout collaborateur en écriture peut créer cette variable (dans un dépôt d'organisation comme dans un dépôt personnel) ;
- il peut aussi modifier le workflow dans sa branche. Le gate n'est une barrière que si les changements de `.github/` sont relus et le job exigé avant fusion.

Avec GitHub Pro ou Team, une variable d'environnement restreint la modification aux administrateurs : créez un environnement, ajoutez `environment: <nom>` aux deux jobs et définissez la variable dans cet environnement. Cette variante n'a pas été testée.

### GitLab CI

Créez `COPPER_BREAK_GLASS` dans *Settings > CI/CD > Variables*, sans l'écrire dans le fichier YAML, puis supprimez-la après usage.

Une variable de pipeline prime sur les variables du projet : sans restriction, un Developer peut donc activer le brise-glace au lancement d'un pipeline. Réglez le rôle minimal autorisé à définir des variables de pipeline sur Maintainer.

### Jenkins

*Build with Parameters*, champ `COPPER_BREAK_GLASS` : le motif ne vaut que pour ce build, et reste dans ses paramètres. Toute personne autorisée à lancer un build peut l'utiliser.

## Secrets dans Jenkins

Une variable du bloc `environment` global est visible de toutes les étapes, de toutes les branches. Pour le jeton de l'API ou l'URI MongoDB, préférez `withCredentials` autour de la seule commande `copper upload`. `copper` ne transmet pas ses variables `COPPER_*` aux scanners, mais cela ne protège pas les autres secrets du job.

## Limites connues

- Images `linux/amd64` uniquement.
- La base de Grype est téléchargée à l'exécution : le job `sca` a besoin d'un accès réseau.
- Les résultats ne sont pas envoyés dans l'onglet *Security* de GitHub.
- Dependabot ne met pas à jour les digests ni les SHA des modèles. C'est à faire à la main à chaque publication.
