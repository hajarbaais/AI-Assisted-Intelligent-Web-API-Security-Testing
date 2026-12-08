# ADR-004 : Modèle de l'application et contrat des plugins v2

**Statut :** accepté (Sprint 2), après relecture de Member A (PR #1) - **Auteurs :** Member B, Member A

## Contexte

En Sprint 2, WARDEN doit « comprendre » la cible : quels endpoints existent, quels paramètres
ils prennent, quels objets métier ils manipulent, quels rôles y ont accès, et quels parcours en
plusieurs étapes existent. Ces informations viennent des plugins de A (crawler, import
OpenAPI/GraphQL, récolte JS, sessions multi-rôles). Elles alimentent l'IA de B (classement des
endpoints en Sprint 2, planificateur en Sprint 4) et l'interface.

Il faut donc **un seul format**, décidé avant de coder des deux côtés.

## Décision 1 : ce que les plugins renvoient (contrat v2)

Le contrat v1 ([ADR-002](0002-plugin-contract.md)) ne change pas. `PluginResult` reçoit
**trois listes en plus**, toutes optionnelles :

```python
class ParamOut(BaseModel):
    name: str
    location: Literal["path", "query", "body", "header", "cookie", "graphql_var"]
    type: Literal["string", "integer", "number", "boolean", "object", "array", "file", "unknown"] = "unknown"
    required: bool | None = None
    example: str | None = None          # le runner masque les jetons et mots de passe

class EndpointOut(BaseModel):
    method: str                         # GET, POST, ... ; "QUERY"/"MUTATION" pour GraphQL
    url: str                            # URL concrète vue : http://localhost:3000/api/Users/42
                                        # import OpenAPI (aucune requête) : base + modèle, status=None
    path_template: str | None = None    # si connu (OpenAPI) : /api/Users/{id} ; sinon calculé par le runner
    operation: str | None = None        # GraphQL : nom de l'opération (pastes, login), dans la clé d'unicité
    api_type: Literal["rest", "graphql", "page"] = "rest"
    source: Literal["crawl", "openapi", "graphql", "js", "traffic", "robots", "manual"]
    params: list[ParamOut] = []
    status: int | None = None           # code HTTP observé, si une requête a été faite
    content_type: str | None = None
    role: str | None = None             # rôle de la session qui a fait la requête (anonymous, user, admin...)
    account: str | None = None          # compte de test utilisé (alice, bob...) : utile pour BOLA en Sprint 4
    auth_required: bool | None = None
    access: Literal["allowed", "denied", "not_found", "redirect", "error", "unknown"] | None = None
                                        # accès observé pour ce rôle ; déduit de status si absent

class WorkflowOut(BaseModel):          # champs en plus acceptés (states, transitions...)
    name: str                           # "checkout", "password reset"
    source: Literal["recorded", "ai", "manual"] = "recorded"
    steps: list[dict]                   # [{"method": "POST", "path_template": "/api/BasketItems", "note": "..."}]
    role: str | None = None
    account: str | None = None

class PluginResult(BaseModel):
    findings: list[FindingOut] = []
    assets: list[AssetOut] = []
    endpoints: list[EndpointOut] = []   # NOUVEAU
    workflows: list[WorkflowOut] = []   # NOUVEAU
    errors: list[str] = []
```

**Règles pour A :**
- Renvoyer l'URL **concrète** observée. Le regroupement en modèle (`/api/Users/42` ->
  `/api/Users/{id}`) est fait par le runner, avec une seule fonction partagée (`normalize_path`).
  Si un plugin connaît déjà le modèle (OpenAPI), il le met dans `path_template`.
- Indiquer `role` dès qu'une requête est faite avec une session : c'est ce qui remplit la matrice
  des rôles.
- Ne jamais mettre de mot de passe ni de jeton dans `example` : le runner les masque quand même,
  mais par sécurité, pas comme règle.

## Décision 2 : tables en base

| Table | Contenu | Rempli par |
|---|---|---|
| `endpoints` | méthode, hôte, `path_template`, type d'API, sources (liste), codes et types vus, `auth_required`, classement IA | runner (plugins A) |
| `parameters` | endpoint, nom, emplacement, type, exemples (masqués), obligatoire, objet métier lié | runner (plugins A) |
| `data_objects` | objet métier (User, Order, Basket...) : pour l'instant une colonne `data_object` dans `parameters` ; table dédiée si besoin au Sprint 4 | IA de B + correction humaine |
| `role_access` | cellule de la matrice : endpoint x (rôle, compte), **observé** (autorisé / refusé / introuvable / inconnu, code HTTP) et **attendu** | observé : plugins A ; attendu : spec ou humain |
| `workflows` | nom, étapes ordonnées, source | plugins A (enregistreur), IA ou humain |
| `llm_calls` | chaque appel IA : but, modèle, durée, tokens, statut, hash du prompt | passerelle LLM (B) |

Unicité d'un endpoint : `(engagement, méthode, hôte, path_template, operation)` (`operation` vide hors
GraphQL). Il n'y a pas de table `roles` : la cellule garde `role` et `account` (les comptes viennent du scope). Une nouvelle observation
**fusionne** (ajout de la source, des paramètres, des codes vus), elle ne crée pas de doublon.

Une cellule où **observé = autorisé** mais **attendu = refusé** est la base des tests d'accès
(BOLA/BFLA) du Sprint 4.

## Décision 3 : regroupement des chemins (`normalize_path`)

Règles par segment, dans l'ordre (sans IA) :

| Forme | Exemple | Devient |
|---|---|---|
| nombre | `/api/Users/42` | `/api/Users/{id}` |
| UUID | `/vehicle/4bae9968-...` | `/vehicle/{uuid}` |
| date `AAAA-MM-JJ` | `/reports/2026-12-08` | `/reports/{date}` |
| e-mail (aussi encodé `%40`) | `/users/alice%40shopai.lab` | `/users/{email}` |
| hexadécimal de 16 caractères ou plus | `/files/a3f9c2e1b7d4e8f0` | `/files/{hash}` |
| identifiant composé : 8+ caractères, 4+ chiffres et un tiret | `/rest/track-order/5267-f73dcd000abcc353` | `/rest/track-order/{id}` |
| lettres et chiffres mélangés, 16 à 31 caractères | `/posts/kWEvtL5yHE5NYbWbeHjKUe` (shortuuid crAPI) | `/posts/{id}` |
| lettres et chiffres mélangés, 32 caractères ou plus | `/reset/Zx81kQ...` | `/reset/{token}` |

Puis deux règles sur l'ensemble des chemins :
- **le modèle venant d'une spec (OpenAPI) gagne toujours** : une URL vue qui correspond à un modèle
  connu (`/users/v1/name1` et `/users/v1/{username}`) est rangée sous ce modèle ;
- **cardinalité** : à la même position, sous le même préfixe, plus de 5 valeurs différentes sont
  regroupées en `{param}` (VAmPI `/books/v1/bookTitle1..16`). Appliquée en fin de scan.

Les extensions de fichiers statiques (`.js`, `.css`, `.png`...) sont classées `page`, pas `rest`.
Code : `backend/warden/appmodel/normalize.py`, cas réels dans `tests/test_normalize_path.py`.

## Décision 4 : classement des endpoints par l'IA (B)

Chaque endpoint reçoit une ou plusieurs catégories :

`auth` (login, inscription, reset, jeton), `admin`, `object_access` (un identifiant d'objet
dans le chemin ou un paramètre), `user_data` (données personnelles), `file` (upload,
téléchargement), `search`, `payment`, `ai_feature` (chatbot, completions), `graphql`,
`debug` (santé, métriques, documentation), `static`, `other`.

1. **Règles d'abord** (expressions régulières, sans IA) : `/login`, `/admin`, `{id}`, `/upload`,
   `/chat`... Gratuit et instantané.
2. **IA ensuite** (bouton dans l'interface, pas pendant le scan : Ollama et le labo Docker ne
   tournent pas en même temps sur 8 Go), seulement pour ce que les règles n'ont pas tranché, par lots de 20 endpoints
   et avec un budget d'appels par engagement. Chaque réponse donne les catégories, une confiance
   et une raison courte.
3. **L'humain a le dernier mot** : une correction dans l'interface est marquée `human` et n'est
   plus jamais écrasée par l'IA.

Les noms d'endpoints et de paramètres sont des **données de la cible**. Comme pour le document de
scope, ils sont passés entre délimiteurs et ne sont jamais traités comme des instructions.

## Partage du travail en Sprint 2

| Qui | Quoi |
|---|---|
| **A** | Plugins qui renvoient `EndpointOut` : crawler Playwright, import OpenAPI/Swagger, GraphQL (introspection ou déduction), récolte JS ; sessions multi-rôles qui remplissent `role` ; enregistreur de workflows qui renvoie `WorkflowOut`. |
| **B** | Tables, fusion dans le runner, `normalize_path`, masquage des secrets, API, interface (explorateur d'endpoints, matrice des rôles, workflows), passerelle LLM v1, classement IA. |

## Pont temporaire

Tant que les plugins renvoient la forme ADR-004 dans `AssetOut(kind="endpoint")` et
`AssetOut(kind="workflow")`, le runner la convertit (`appmodel/merge.py`, `from_assets`). Les deux
chemins remplissent les mêmes tables. Les plugins peuvent passer à `PluginResult.endpoints` /
`.workflows` quand ils veulent ; `ctx.endpoints` et `ctx.workflows` contiennent ce qui a déjà été trouvé.

## Réponses de A (PR #1)

1. `normalize_path` : règles complétées (décision 3).
2. `role` et `account` : oui, remplis par le gestionnaire de sessions ; `role="anonymous"`,
   `account=None` pour la session sans connexion.
3. GraphQL : une ligne par opération, avec `operation` dans la clé d'unicité.
4. Mots de passe des comptes de test : en dev, `lab/credentials.local.yaml` (ignoré par git).
   Une table `credentials` (secret chiffré, saisi dans l'interface) est prévue côté plateforme (B) ;
   il suffira alors de remplacer `load_credentials()` dans `warden/auth/sessions.py`.
