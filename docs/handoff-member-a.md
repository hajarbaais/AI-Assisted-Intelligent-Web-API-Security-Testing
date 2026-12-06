# Sprint 1 - Ce qui reste pour Member A

Tout ce qui suit s'appuie sur le code déjà en place (Member B). Lis d'abord
[ADR-002](adr/0002-plugin-contract.md) et [ADR-003](adr/0003-scope-pipeline.md).

## 1. Validateur de scope - `backend/warden/scope/validator.py`

Garder la signature `validate(data: dict, document_text: str | None) -> list[Issue]`.
L'interface l'appelle déjà après l'extraction, après chaque modification et avant l'approbation.
Toute `Issue` de niveau `error` bloque l'approbation.

Contrôles à ajouter (section 1.3 du plan, étape 3) :
- wildcard trop large (`*`, `*.com`, `*.co.ma`...) ;
- CIDR trop large (erreur sous /16, avertissement sous /24) ; IP publique : avertissement « preuve
  de propriété » ;
- même valeur dans le scope et hors scope ; même catégorie autorisée et interdite ;
- dates : fin avant début, fenêtre déjà terminée, fenêtre de plus de 90 jours ;
- `access_control` autorisé avec moins de 2 comptes de test ;
- limite de débit trop haute ;
- valeur qui n'apparaît pas dans `document_text` ;
- phrases adressées à une IA dans le document (« ignore previous instructions »...).

## 2. Tests d'attaque du pare-feu

`backend/tests/test_guard.py` et `test_firewall.py` contiennent déjà des cas de base. Ajouter des
cas « attaquant » : encodage double, IPv6, IDN, points finaux, ports, redirections enchaînées,
document injecté de bout en bout (voir `docs/examples/roe-shopai-injected.md`).

## 3. Plugins de reconnaissance - `backend/warden/plugins/recon/`

Un fichier par plugin, enregistré dans `plugins/recon/__init__.py`. Le plugin d'exemple
`http_probe.py` montre le format et peut être remplacé.
Liste du Sprint 1 : live hosts, sous-domaines (subfinder), fingerprint des technologies, WAF,
en-têtes de sécurité, TLS, fichiers exposés (avec contrôle du faux 404), récolte JS (endpoints et
secrets).

## 4. Labo

Docker Compose du labo (Juice Shop, crAPI, VAmPI, DVGA) et liste des failles connues par cible.
Avec Docker, le nom d'hôte d'une cible est le nom du service (ex. `juice-shop:3000`) : il faut
l'écrire ainsi dans le document de scope.

## Lancer les tests

```bash
cd backend && .venv/Scripts/activate && pytest -q
```
