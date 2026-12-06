# ADR-004 : Modèle de l'application et contrat des plugins v2

**Statut :** proposé (Sprint 2) - **Auteur :** Member B - **À valider par :** Member A avant le code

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
    path_template: str | None = None    # si connu (OpenAPI) : /api/Users/{id} ; sinon calculé par le runner
    api_type: Literal["rest", "graphql", "page"] = "rest"
    source: Literal["crawl", "openapi", "graphql", "js", "traffic", "robots", "manual"]
    params: list[ParamOut] = []
    status: int | None = None           # code HTTP observé, si une requête a été faite
    content_type: str | None = None
    role: str | None = None             # rôle de la session qui a fait la requête (anonymous, user, admin...)
    account: str | None = None          # compte de test utilisé (alice, bob...) : utile pour BOLA en Sprint 4
    auth_required: bool | None = None

class WorkflowOut(BaseModel):
    name: str                           # "checkout", "password reset"
    source: Literal["recorded", "ai", "manual"] = "recorded"
    steps: list[dict]                   # [{"method": "POST", "path_template": "/api/BasketItems", "note": "..."}]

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
| `data_objects` | objet métier (User, Order, Basket...), champ identifiant, forme de l'identifiant (séquentiel, UUID...) | IA de B (Sprint 2) + correction humaine |
| `roles` | rôle, compte de test du scope associé | créé depuis le scope approuvé |
| `role_access` | cellule de la matrice : endpoint x rôle, **observé** (autorisé / refusé / inconnu, code HTTP) et **attendu** | observé : plugins A ; attendu : spec ou humain |
| `workflows` | nom, étapes ordonnées, source | plugins A (enregistreur), IA ou humain |
| `llm_calls` | chaque appel IA : but, modèle, durée, tokens, statut, hash du prompt | passerelle LLM (B) |

Unicité d'un endpoint : `(engagement, méthode, hôte, path_template)`. Une nouvelle observation
**fusionne** (ajout de la source, des paramètres, des codes vus), elle ne crée pas de doublon.

Une cellule où **observé = autorisé** mais **attendu = refusé** est la base des tests d'accès
(BOLA/BFLA) du Sprint 4.

## Décision 3 : regroupement des chemins (`normalize_path`)

Un segment de chemin est remplacé par un paramètre s'il est :

| Forme | Exemple | Devient |
|---|---|---|
| nombre | `/api/Users/42` | `/api/Users/{id}` |
| UUID | `/orders/3f2b...-...` | `/orders/{uuid}` |
| hexadécimal de 16 caractères ou plus | `/files/a3f9c2e1b7d4e8f0` | `/files/{hash}` |
| jeton long (24 caractères ou plus, lettres et chiffres mélangés) | `/reset/Zx81kQ...` | `/reset/{token}` |

Les extensions de fichiers statiques (`.js`, `.css`, `.png`...) sont classées `page`, pas `rest`.

## Décision 4 : classement des endpoints par l'IA (B)

Chaque endpoint reçoit une ou plusieurs catégories :

`auth` (login, inscription, reset, jeton), `admin`, `object_access` (un identifiant d'objet
dans le chemin ou un paramètre), `user_data` (données personnelles), `file` (upload,
téléchargement), `search`, `payment`, `ai_feature` (chatbot, completions), `graphql`,
`debug` (santé, métriques, documentation), `static`, `other`.

1. **Règles d'abord** (expressions régulières, sans IA) : `/login`, `/admin`, `{id}`, `/upload`,
   `/chat`... Gratuit et instantané.
2. **IA ensuite**, seulement pour ce que les règles n'ont pas tranché, par lots de 20 endpoints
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

## Questions ouvertes pour A

1. Les règles de `normalize_path` (décision 3) te conviennent-elles pour Juice Shop et crAPI ?
2. Ton gestionnaire de sessions peut-il remplir les deux champs : `role` comme dans le scope
   (`user`, `admin`) et `account` pour le compte (`alice`, `bob`) ? Les deux sont nécessaires :
   le rôle pour BFLA (fonction admin appelée par un user), le compte pour BOLA (Alice lit l'objet
   de Bob).
3. Pour GraphQL : une ligne par opération (`QUERY users`, `MUTATION login`) te convient-elle ?
