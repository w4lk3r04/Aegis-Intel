# Aegis Intel — Quick-Start Operational Guide

> **Platform:** AI-powered Threat Intelligence Platform  
> **Stack:** FastAPI · PostgreSQL · Redis · Celery · Ollama · React (Next.js)

---

## Prerequisites

| Requirement | Version |
|-------------|---------|
| Docker Desktop | 24+ |
| Docker Compose | v2+ (bundled with Docker Desktop) |
| 8 GB RAM | recommended (Ollama model needs ~2 GB) |

No local Python or Node.js install required — everything runs inside containers.

---

## 1  Configure Environment

Copy the example env file and edit values as needed:

```bash
cp .env.example .env   # or edit the existing .env
```

Key variables to set:

```dotenv
# Database
DATABASE_URL=postgresql://tip_user:tip_pass@postgres:5432/tip_db

# Redis
REDIS_URL=redis://redis:6379/0

# LLM (Ollama runs in a container)
OLLAMA_URL=http://ollama:11434
OLLAMA_MODEL=qwen2.5:1.5b

# Organization context (used to score relevance to your environment)
ORG_NAME=Your Organization
ORG_COUNTRIES=Rwanda,Kenya,Uganda
ORG_TECH_STACK=Strapi,Node.js,PostgreSQL,Docker,Nginx
ORG_DOMAINS=example.com
ORG_CRITICAL_ASSETS=production-db,auth-service

# Alerting (optional)
SMTP_HOST=
SLACK_WEBHOOK_URL=
```

---

## 2  Start the Platform

```bash
docker compose up -d
```

First start takes 3–5 minutes to pull images and run database migrations.

Check that all services are healthy:

```bash
docker compose ps
```

Expected output:

```
NAME          STATUS
postgres      Up (healthy)
redis         Up
ollama        Up
backend       Up
celery        Up
celery-beat   Up
frontend      Up
```

Pull the LLM model (one-time, ~1 GB download):

```bash
docker compose exec ollama ollama pull qwen2.5:1.5b
```

---

## 3  Access the Dashboard

Open your browser at:

```
http://localhost:3000
```

Log in with the default admin credentials set in your `.env` file
(see `ADMIN_EMAIL` / `ADMIN_PASSWORD`), or use the `/api/v1/auth/register` endpoint
to create your first user.

---

## 4  Access the API

Interactive Swagger documentation:

```
http://localhost:8000/api/docs
```

ReDoc documentation:

```
http://localhost:8000/api/redoc
```

### Key endpoints

| Endpoint | Description |
|----------|-------------|
| `GET  /api/v1/dashboard/overview` | Live counts: alerts, vulnerabilities, KEVs, indicators |
| `GET  /api/v1/dashboard/threat-timeline?days=30` | Daily alert counts |
| `GET  /api/v1/dashboard/attack-heatmap` | MITRE ATT&CK technique frequency |
| `GET  /api/v1/alerts/` | List alerts (filter by `severity`, `status`) |
| `PATCH /api/v1/alerts/{id}/status` | Update alert status |
| `GET  /api/v1/vulnerabilities/` | List vulnerabilities (filter by `severity`, `is_kev`) |
| `GET  /api/v1/vulnerabilities/{cve_id}` | Single vulnerability by CVE ID |
| `GET  /api/v1/indicators/` | List IOCs (filter by `type`, `severity`) |
| `POST /api/v1/indicators/search` | Search IOCs by value `{"query": "192.168"}` |
| `GET  /api/v1/dashboard/recommendations` | Latest AI-generated strategy recommendations |
| `POST /api/v1/dashboard/recommendations/trigger` | Manually trigger recommendation generation |
| `POST /api/v1/dashboard/strategy/generate` | Generate a custom threat strategy from material |

---

## 5  Trigger Feed Collection

### Manual (immediate)

```bash
docker compose exec celery \
  celery -A app.celery_app call app.tasks.feed_tasks.collect_all_feeds
```

Or via the API:

```bash
curl -X POST http://localhost:8000/api/v1/feeds/trigger
```

### Automatic schedule

Celery Beat runs the following jobs automatically:

| Job | Schedule |
|-----|----------|
| Collect all feeds | Daily at 00:00 UTC |
| Enrich pending items | Every 30 minutes |
| Generate recommendations | Daily at 00:10 UTC |

---

## 6  Customize Organization Context

The relevance scorer and LLM use your organization profile to prioritise findings.
Edit these `.env` variables and restart the backend:

```dotenv
ORG_NAME=Acme Corp
ORG_COUNTRIES=Nigeria,Ghana
ORG_TECH_STACK=Django,React,MySQL,AWS,Kubernetes
ORG_DOMAINS=acmecorp.com,internal.acmecorp.com
ORG_CRITICAL_ASSETS=payment-gateway,user-db,api-gateway
```

```bash
docker compose restart backend celery celery-beat
```

---

## 7  Monitor Logs

```bash
# All services
docker compose logs -f

# Backend only
docker compose logs -f backend

# Celery worker
docker compose logs -f celery

# Feed collection output
docker compose exec celery \
  celery -A app.celery_app inspect active
```

Recommendation JSON files are written to `/app/logs/recommendations/` inside
the backend container:

```bash
docker compose exec backend ls /app/logs/recommendations/
```

---

## 8  Troubleshooting

### Feed collection fails with database errors

Ensure the database is migrated:

```bash
docker compose exec backend alembic upgrade head
```

### `asyncpg.exceptions.DataError: invalid input for query argument`

All date fields now pass through `_parse_datetime()` in `feed_tasks.py`.
If you see this error, check that your feed collector returns `published_date`,
`modified_date`, and `kev_date_added` as strings in ISO 8601 or `YYYY-MM-DD` format,
or as Python `datetime` objects.

### Ollama model not found

```bash
docker compose exec ollama ollama list        # check available models
docker compose exec ollama ollama pull qwen2.5:1.5b
```

### Frontend cannot reach the API

Check CORS settings in `.env`:

```dotenv
CORS_ORIGINS=["http://localhost:3000"]
```

Restart after changes:

```bash
docker compose restart backend
```

### Redis connection refused

```bash
docker compose restart redis
docker compose logs redis
```

### Celery tasks not running

```bash
# Restart worker and beat scheduler
docker compose restart celery celery-beat

# Verify the worker is connected
docker compose exec celery \
  celery -A app.celery_app inspect ping
```

---

## 9  Stop the Platform

```bash
docker compose down        # stop containers, keep data volumes
docker compose down -v     # stop containers and DELETE all data
```

---

## 10  Architecture Overview

```
Threat Feeds (CISA KEV, NVD, GitHub Advisories, Ransomware.live)
      │
      ▼
Celery Worker  ──►  Collector  ──►  Normalizer (STIX)
                                          │
                                          ▼
                               Classifier + Relevance Scorer
                                          │
                                          ▼
                               LLM Analyzer (Ollama)
                                          │
                          ┌───────────────┴──────────────┐
                          ▼                               ▼
                   PostgreSQL DB               Recommendation Engine
                   (alerts, vulns,             (Redis cache + JSON files)
                    indicators)
                          │
                          ▼
                   FastAPI Backend  ──►  Next.js Dashboard
                   (port 8000)           (port 3000)
```
