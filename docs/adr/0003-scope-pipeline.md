# ADR-003 : Pipeline du scope (phase 1) et pare-feu

**Statut :** accepté (Sprint 1) - **Auteurs :** Member B (extraction, revue, pare-feu), Member A (validateur)

## Règle principale

WARDEN ne travaille jamais directement à partir du document brut. L'IA propose, l'humain décide,
un composant sans IA applique.

## Étapes et responsabilités

| Étape | Code | Qui |
|---|---|---|
| Lecture du document + détection du texte caché | `scope/documents.py` | B |
| Extraction par le LLM local, avec phrase source par champ | `scope/extraction.py` | B |
| Contrôles de sécurité déterministes | `scope/validator.py` | **A** |
| Revue et approbation (version figée, hash, approbateur) | `scope/service.py`, `ScopeReview.tsx` | B |
| Application : couche 1 dans le client HTTP | `core/http.py` + `scope/guard.py` | B |
| Application : couche 2 dans mitmproxy | `proxy/scope_firewall.py` | B |
| Tests d'attaque du pare-feu | `tests/` | **A** |

## Défenses contre un document malveillant

- Le texte caché (DOCX masqué, blanc ou minuscule ; commentaires Markdown) n'est **pas** envoyé
  au LLM et **bloque l'approbation**.
- Le document est passé entre `<document>` et `</document>`. Une fausse balise de fin dans le
  document est neutralisée.
- Une cible proposée par le LLM qui n'apparaît pas dans le texte visible n'est jamais ajoutée.
- Une phrase source inventée par le LLM est signalée.
- Une valeur absente du document reste vide et marquée « à confirmer » : le modèle ne devine pas.

## Pare-feu

- Refus par défaut. Les règles hors scope sont prioritaires et couvrent les sous-domaines.
- Le chemin est normalisé (`..`, `%2f`, majuscules) avant de comparer avec les chemins exclus.
- Les URL contenant des identifiants (`http://a@b`) sont refusées.
- En dehors de la fenêtre de test, tout est refusé.
- Pas de fichier de scope, ou un fichier invalide : mitmproxy bloque tout.
