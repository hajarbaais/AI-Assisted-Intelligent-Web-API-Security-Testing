# WARDEN lab (Member A)

Intentionally vulnerable targets with a known list of flaws (**ground truth**),
used to measure WARDEN (recall, precision) in Sprint 7. Local only: every port is
bound to `127.0.0.1`. Never expose these apps to a network.

| Target | URL | What it covers | Ground truth |
|---|---|---|---|
| OWASP Juice Shop | http://localhost:3000 | Angular SPA + REST, OWASP Top 10, 100+ challenges | [juice-shop.yaml](ground_truth/juice-shop.yaml) |
| VAmPI | http://localhost:5002 | small REST API, OWASP API Top 10 (BOLA, mass assignment...) | [vampi.yaml](ground_truth/vampi.yaml) |
| DVGA | http://localhost:5013 | GraphQL: introspection, batching, injections | [dvga.yaml](ground_truth/dvga.yaml) |
| crAPI | http://localhost:8888 | microservices, BOLA/BFLA, JWT (heavy, run alone) | [crapi.yaml](ground_truth/crapi.yaml) |
| ShopAI | (Sprint 5-6) | our own app, seeded flaws | [../docs/shopai-features.md](../docs/shopai-features.md) |

## Start / stop

```bash
docker compose -f lab/docker-compose.yml up -d            # the 3 light targets
docker compose -f lab/docker-compose.yml up -d juice-shop # one target only
docker compose -f lab/docker-compose.yml ps
docker compose -f lab/docker-compose.yml down
```

crAPI (about 2-3 GB RAM, so stop the other targets and Ollama first):

```bash
git clone https://github.com/OWASP/crAPI && cd crAPI/deploy/docker
docker compose -f docker-compose.yml --compatibility up -d   # web UI on :8888, mailhog on :8025
```

## Scope document for the lab

[`docs/examples/roe-lab.md`](../docs/examples/roe-lab.md) lists the lab targets
(`localhost:3000`, `localhost:5002`, `localhost:5013`). Upload it in the UI, review and approve,
then start a recon scan. If the WARDEN backend runs **inside** Docker Compose, the hosts are
the service names instead (`juice-shop:3000`, ...), and the lab network must be shared.

## Ground truth format

Each `ground_truth/<target>.yaml` lists the known vulnerabilities:

```yaml
- id: JS-SQLI-01            # stable id used by the benchmark
  title: SQL injection in login
  category: web_vulns       # scope test category -> which WARDEN module should find it
  owasp: A03:2021           # OWASP Top 10 2021, or API1:2023 for API Top 10
  wstg: WSTG-INPV-05
  cwe: 89
  endpoint: POST /rest/user/login
  parameter: email
  sprint: 3                 # sprint in which WARDEN is expected to detect it
  source: "Juice Shop challenge 'Login Admin'"
```

A `recon:` section lists what the recon scan must find (technologies, files,
endpoints). It was **checked against the running app** with `lab/recon_demo.py`.
