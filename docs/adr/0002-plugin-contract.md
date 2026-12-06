# ADR-002 : Contrat des plugins

**Statut :** accepté (Sprint 1) - **Auteur :** Member B - **À relire par :** Member A

Chaque test de WARDEN est un plugin. Le runner (et à partir du Sprint 4 le planificateur IA)
choisit les plugins **uniquement à partir de leurs métadonnées**.

## Interface (`backend/warden/core/plugin.py`)

```python
@register
class MyPlugin(Plugin):
    meta = PluginMeta(
        id="recon.security_headers",   # unique ; préfixe = famille
        name="Security headers",
        category="recon",              # une catégorie du scope : recon, web_vulns, api_vulns, ...
        intensity="safe",              # safe | intrusive | destructive
        wstg=("WSTG-CONF-12",),
        description="...",
    )

    def applies_to(self, target, ctx) -> bool: ...     # optionnel
    def run(self, target, ctx) -> PluginResult: ...     # obligatoire
    def verify(self, finding, ctx) -> FindingOut: ...   # optionnel : re-test déterministe
```

- `target.base_url` : URL de départ (ex. `http://localhost:3000`).
- `ctx.http` : **le seul client HTTP autorisé** (`ScopedClient`). Il vérifie le scope à chaque
  requête et à chaque redirection, applique la limite de débit et écrit l'audit.
- `ctx.assets` / `ctx.assets_of("technology")` : ce que les plugins précédents ont trouvé.
- `ctx.log("message")` : écrit dans le journal en direct.
- Retour : `PluginResult(findings=[FindingOut...], assets=[AssetOut...], errors=[...])`.

## Règles

1. Un plugin n'écrit jamais en base : il retourne un résultat, le runner l'enregistre.
2. Un plugin ne crée jamais son propre client HTTP.
3. Un plugin n'attrape pas `OutOfScopeError` pour réessayer autrement.
4. La catégorie et l'intensité doivent être exactes : le runner saute un plugin que le scope
   n'autorise pas.
5. Pour l'enregistrer, importer le module dans `warden/plugins/<famille>/__init__.py`.
