# AI Threat Intelligence Platform (TIP)

A production-ready, self-hosted threat intelligence platform that automates threat intelligence collection, normalization, enrichment, relevance scoring, classification, storage, and alerting.

## Features

- **Multi-Source Feed Collection**: OSINT, Vulnerabilities, Dark Web, Regulatory, Breach data
- **AI-Powered Analysis**: Automated relevance scoring, classification, and correlation
- **STIX 2.1 Normalization**: All feeds normalized to STIX 2.1 format
- **Enrichment**: MITRE ATT&CK, CAPEC, CWE, EPSS, CISA KEV, GeoIP, WHOIS
- **PIR/SIR Classification**: Automatic intelligence classification
- **Multi-Channel Alerting**: Email, Slack, Webhooks
- **Comprehensive Dashboard**: React-based UI with threat overview, analytics, and investigation tools
- **REST API**: Full CRUD and search capabilities
- **Enterprise Security**: JWT auth, RBAC, audit logs, encrypted secrets

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                         Frontend (React)                    │
│                    Dashboard & Visualization                │
└─────────────────────┬───────────────────────────────────────┘
                      │ HTTPS/REST API
┌─────────────────────▼───────────────────────────────────────┐
│                    API Gateway (FastAPI)                    │
│              Authentication & Rate Limiting                 │
└─────────────┬───────────────────────────────────────────────┘
              │
┌─────────────▼───────────────────────────────────────────────┐
│                    Service Layer                            │
├─────────────────────────────────────────────────────────────┤
│  Feed Collector │ Normalizer │ AI Engine │ Enrichment       │
│  Alerting       │ Storage    │ Analytics │ Reporting        │
└─────────────┬───────────────────────────────────────────────┘
              │
┌─────────────▼───────────────────────────────────────────────┐
│                    Data Layer                               │
├─────────────────────────────────────────────────────────────┤
│  PostgreSQL │ OpenSearch │ Qdrant │ Neo4j │ Redis           │
└─────────────────────────────────────────────────────────────┘
```

## Quick Start

### Prerequisites

- Docker & Docker Compose
- 16GB+ RAM recommended
- 50GB+ disk space

### Installation

1. Clone the repository
2. Copy environment configuration:
   ```bash
   cp .env.example .env
   ```
3. Configure your environment variables in `.env`
4. Start the platform:
   ```bash
   docker-compose up -d
   ```
5. Access the dashboard at `https://localhost:3000`
6. Default credentials: admin@tip.local / changeme

### Configuration

Edit `.env` to configure:
- Database credentials
- API keys (VirusTotal, AbuseIPDB, etc.)
- SMTP settings for email alerts
- Slack webhook URLs
- Organization profile and context

## Technology Stack

- **Backend**: FastAPI, Python 3.11+
- **Frontend**: React 18, TypeScript, Material-UI
- **Databases**: PostgreSQL, OpenSearch, Qdrant, Neo4j
- **Queue**: Redis, Celery
- **AI/LLM**: Ollama (local LLM support)
- **Monitoring**: Prometheus, Grafana

## Documentation

- [Architecture](docs/architecture.md)
- [API Documentation](docs/api.md)
- [Feed Configuration](docs/feeds.md)
- [Deployment Guide](docs/deployment.md)
- [Development Guide](docs/development.md)

## License

MIT License

By -- w4lk3r04 --
