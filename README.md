# WARDEN - AI-Assisted Intelligent Web & API Security Testing

**W**eb & **A**PI **R**easoning-**D**riven **E**xploitation **N**avigator.

Plateforme de test d'intrusion web et API pilotée par une IA locale, avec un contrôle strict
du périmètre. **Usage uniquement sur des cibles autorisées** (laboratoire ou autorisation écrite).
Le scan refuse de démarrer sans scope approuvé.

## État : Sprint 1 (partie Member B)

| Fonctionnalité | État |
|---|---|
| API FastAPI (engagements, scope, scans, assets, findings, audit) | fait |
| Base de données (SQLite en dev, PostgreSQL en Docker) | fait |
| File de tâches Celery/Redis (+ mode « eager » sans Redis en dev) | fait |
| Contrat des plugins + runner + plugin d'exemple `recon.http_probe` | fait |
| Phase 1 : document de scope -> extraction par IA locale -> vérification -> approbation | fait |
| Détection du texte caché (prompt injection) dans DOCX / Markdown | fait |
| Pare-feu de scope : couche 1 (client HTTP) + couche 2 (addon mitmproxy) | fait |
| Interface React : création, upload, revue du scope, recon, audit, journal en direct | fait |
| Validateur de scope : wildcards/CIDR trop larges, conflits, dates, comptes, injection (Member A) | fait |
| Tests d'attaque du pare-feu : encodages, IPv6, IDN, redirections, document injecté (Member A) | fait |
| Plugins recon : hôtes, sous-domaines, fingerprint, WAF, en-têtes/cookies/CORS, TLS, fichiers exposés, JS (Member A) | fait |
| Labo Docker (Juice Shop, VAmPI, DVGA) + vérité terrain + mapping WSTG (Member A) | fait - voir [lab/README.md](lab/README.md) |

## Démarrage rapide (développement, sans Docker)

Prérequis : Python 3.11+, Node 20+, et Ollama pour l'extraction IA.

```bash
# 1. Backend
cd backend
python -m venv .venv
.venv/Scripts/activate            # Linux/WSL : source .venv/bin/activate
pip install -e ".[dev]"
pytest -q                         # tous les tests doivent passer
uvicorn warden.api.main:app --reload --port 8000

# 2. Frontend (autre terminal)
cd frontend
npm install
npm run dev                       # http://localhost:5173

# 3. Modèle local (WSL ou Windows)
ollama pull qwen2.5:7b
ollama serve
```

En dev, `WARDEN_EAGER=1` (par défaut) : les tâches tournent dans un thread de l'API, donc ni Redis
ni Celery ne sont nécessaires.

### Variables d'environnement

| Variable | Défaut | Rôle |
|---|---|---|
| `DATABASE_URL` | `sqlite:///./warden.db` | base de données |
| `WARDEN_EAGER` | `1` | `0` = utiliser Celery + Redis |
| `REDIS_URL` | `redis://localhost:6379/0` | broker Celery |
| `OLLAMA_URL` | `http://localhost:11434` | serveur Ollama |
| `WARDEN_LLM_MODEL` | `qwen2.5:7b` | modèle utilisé pour l'extraction |
| `WARDEN_PROXY_URL` | vide | passer tout le trafic de scan par le pare-feu mitmproxy |
| `WARDEN_DATA_DIR` | `./data` | fichiers partagés (scope actif, audit du pare-feu) |

## Démarrage avec Docker

```bash
cp .env.example .env
docker compose up --build
```
UI : http://localhost:8081 - API : http://localhost:8000/docs.
Ollama reste en dehors de Docker. Dans WSL, lance-le avec `OLLAMA_HOST=0.0.0.0 ollama serve`.
Avec 8 Go de RAM, ne lance pas Ollama et les cibles du labo sur la même machine.

## Comment marche la phase 1

1. **Upload** du document de scope (PDF, DOCX, Markdown) dans l'onglet *1. Scope*.
2. **Extraction** : le modèle local remplit le schéma du scope. Chaque valeur est accompagnée de
   la phrase source. Le document est passé comme *donnée* entre délimiteurs, jamais comme instruction.
   Une cible absente du texte visible n'est jamais ajoutée.
3. **Vérifications** automatiques sans IA (validateur, Member A) et texte caché détecté.
4. **Revue humaine** : chaque champ est affiché à côté de sa phrase source, les erreurs en rouge.
   L'approbation est bloquée tant qu'il reste une erreur. La version approuvée devient non modifiable,
   avec le hash du document, l'approbateur et la date.
5. **Application** : chaque requête passe par le `ScopeGuard` (client HTTP) puis par le pare-feu
   mitmproxy. Les requêtes hors scope ne partent jamais et apparaissent dans l'onglet *Audit*.

Exemples de documents : [docs/examples/](docs/examples/) (un propre, un avec injection cachée).

## Démo Sprint 1 (labo)

```bash
docker compose -f lab/docker-compose.yml up -d juice-shop vampi
cd backend && . .venv/bin/activate
python ../lab/recon_demo.py --offline     # sans LLM ; sans --offline : extraction réelle par Ollama
```
Résultat attendu sur Juice Shop : 60+ endpoints extraits du JS, `/ftp` listé, `/metrics` et
`/api-docs` exposés, CORS `*`, 0 requête hors scope. Détails : [lab/README.md](lab/README.md),
mapping WSTG : [docs/wstg-mapping.md](docs/wstg-mapping.md).

## Structure

```
backend/
  warden/
    api/          FastAPI (routes, WebSocket du journal en direct)
    ai/llm.py     passerelle LLM (Ollama, FakeLLM pour les tests)
    scope/        schéma, documents, extraction IA, validateur (A), guard, service phase 1
    core/         client HTTP limité au scope, contrat des plugins, runner
    plugins/      plugins (recon/ ... ajoutés par Member A)
    worker/       tâches Celery
  proxy/          addon mitmproxy : pare-feu de scope
  tests/
frontend/         React + TypeScript (Vite)
docs/adr/         décisions d'architecture
```

## Règles de travail

- Branches : `main` (stable), `dev`, `feature/<epic>-<nom>`. Pas de push direct sur `main`.
- Chaque pull request est relue par l'autre membre, et la CI doit passer.
- Aucun secret dans le dépôt (`.env` est ignoré). Les mots de passe des comptes de test ne vont
  jamais dans le document de scope.
