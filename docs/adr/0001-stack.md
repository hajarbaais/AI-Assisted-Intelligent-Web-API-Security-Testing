# ADR-001 : Stack technique

**Statut :** accepté (Sprint 1) - **Auteur :** Member B

## Décision

| Besoin | Choix | Raison |
|---|---|---|
| API | FastAPI (Python) | même langage que les outils offensifs et l'IA, OpenAPI automatique |
| Base de données | PostgreSQL (Docker), SQLite (dev et tests) | gratuit ; SQLite évite toute installation sur un PC de 8 Go |
| ORM | SQLAlchemy 2.0 | la 2.1 contient un module compilé bloqué par le contrôle d'applications de Windows |
| File de tâches | Celery + Redis, mode « eager » en dev | scans longs hors de l'API ; mode eager = aucun service à lancer en dev |
| Journal en direct | table `events` + WebSocket qui lit les nouvelles lignes | marche pareil avec SQLite et PostgreSQL, garde l'historique, pas de pub/sub à gérer |
| IA | Ollama local (qwen2.5:7b par défaut), sorties JSON par schéma | gratuit, les données de la cible ne quittent pas la machine |
| Proxy | mitmproxy (addon Python) | permet de réutiliser exactement le même code `ScopeGuard` |
| Frontend | React + TypeScript + Vite, sans bibliothèque UI | peu de dépendances, build rapide |

## Conséquences

- Tout est gratuit et open source.
- `warden/scope/guard.py` n'utilise que la bibliothèque standard, pour être importable dans le
  conteneur mitmproxy.
