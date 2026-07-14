# Project Structure

```
CTI Artefactor/
├── docker-compose.yml          # Main orchestration file
├── .env.example                # Environment configuration template
├── .gitignore
├── README.md
├── INSTALLATION.md
├── PROJECT_STRUCTURE.md
│
├── backend/                    # Python/FastAPI Backend
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py            # FastAPI application entry
│   │   ├── celery_app.py      # Celery configuration
│   │   │
│   │   ├── core/              # Core configurations
│   │   │   ├── config.py      # Settings & environment
│   │   │   ├── database.py    # Database connection
│   │   │   └── logging_config.py
│   │   │
│   │   ├── models/            # SQLAlchemy ORM models
│   │   │   ├── user.py
│   │   │   ├── feed.py
│   │   │   ├── indicator.py
│   │   │   ├── vulnerability.py
│   │   │   ├── alert.py
│   │   │   ├── threat_actor.py
│   │   │   ├── campaign.py
│   │   │   ├── report.py
│   │   │   └── audit_log.py
│   │   │
│   │   ├── api/               # REST API endpoints
│   │   │   └── v1/
│   │   │       ├── router.py
│   │   │       └── endpoints/
│   │   │           ├── auth.py
│   │   │           ├── feeds.py
│   │   │           ├── indicators.py
│   │   │           ├── vulnerabilities.py
│   │   │           ├── alerts.py
│   │   │           ├── threat_actors.py
│   │   │           ├── campaigns.py
│   │   │           ├── reports.py
│   │   │           └── dashboard.py
│   │   │
│   │   ├── services/          # Business logic
│   │   │   ├── feeds/         # Feed collectors
│   │   │   │   ├── base_collector.py
│   │   │   │   ├── alienvault_otx.py
│   │   │   │   ├── misp_collector.py
│   │   │   │   ├── nvd_collector.py
│   │   │   │   ├── cisa_kev_collector.py
│   │   │   │   ├── github_advisories_collector.py
│   │   │   │   └── ransomware_live_collector.py
│   │   │   │
│   │   │   ├── normalization/
│   │   │   │   └── stix_normalizer.py  # STIX 2.1 conversion
│   │   │   │
│   │   │   ├── classification/
│   │   │   │   └── pir_sir_classifier.py
│   │   │   │
│   │   │   ├── ai/            # AI-powered analysis
│   │   │   │   ├── relevance_scorer.py
│   │   │   │   └── llm_analyzer.py
│   │   │   │
│   │   │   ├── enrichment/    # Data enrichment
│   │   │   │   ├── mitre_enricher.py
│   │   │   │   ├── epss_enricher.py
│   │   │   │   ├── geoip_enricher.py
│   │   │   │   └── virustotal_enricher.py
│   │   │   │
│   │   │   └── alerting/      # Notification services
│   │   │       ├── alert_manager.py
│   │   │       ├── email_notifier.py
│   │   │       └── slack_notifier.py
│   │   │
│   │   └── tasks/             # Celery background tasks
│   │       ├── feed_tasks.py
│   │       └── enrichment_tasks.py
│   │
│   └── database/
│       └── init.sql           # Database initialization
│
├── frontend/                  # React/TypeScript Frontend
│   ├── Dockerfile
│   ├── package.json
│   ├── tsconfig.json
│   ├── vite.config.ts
│   ├── index.html
│   └── src/
│       ├── main.tsx
│       ├── App.tsx
│       ├── components/
│       │   └── Layout.tsx
│       └── pages/
│           ├── Dashboard.tsx
│           ├── Alerts.tsx
│           ├── Vulnerabilities.tsx
│           ├── Indicators.tsx
│           ├── ThreatActors.tsx
│           ├── Campaigns.tsx
│           ├── Feeds.tsx
│           └── Reports.tsx
│
└── monitoring/                # Monitoring configuration
    ├── prometheus.yml
    └── grafana/
        ├── dashboards/
        └── datasources/
```

## Component Description

### Backend Services

**Feed Collectors**: Automated collection from multiple threat intelligence sources
- AlienVault OTX, MISP, NVD, CISA KEV
- GitHub Advisories, Ransomware.live
- Support for REST, RSS, TAXII protocols

**Normalization**: Convert all feeds to STIX 2.1 format for consistency

**AI Analysis**:
- Relevance scoring based on organization context
- LLM-powered threat summaries (executive & technical)
- Automatic MITRE ATT&CK technique extraction

**Classification**: PIR/SIR categorization using rules + LLM reasoning

**Enrichment**: Additional context from:
- MITRE ATT&CK framework
- EPSS scores (exploitation probability)
- CISA KEV catalog
- GeoIP data
- VirusTotal/AbuseIPDB (optional)

**Alerting**: Multi-channel notifications
- Email (SMTP)
- Slack webhooks
- Webhook integrations

### Data Storage

- **PostgreSQL**: Structured threat intelligence data
- **OpenSearch**: Full-text search and indexing
- **Qdrant**: Vector embeddings for AI similarity search
- **Neo4j**: Relationship graphs (threat actors, campaigns, IOCs)
- **Redis**: Task queue and caching

### Frontend

React-based dashboard with:
- Threat overview and statistics
- Alert management
- Vulnerability tracking
- IOC database
- Threat actor profiles
- Campaign tracking
- Report generation

### Background Jobs (Celery)

- Scheduled feed collection (default: every 6 hours)
- Automated enrichment
- Alert generation
- Report generation

## Key Features

1. **Automated Collection**: Scheduled polling of 10+ threat intel sources
2. **AI-Powered Relevance**: Context-aware scoring based on your tech stack
3. **STIX 2.1 Normalization**: All data in standard format
4. **Local LLM**: Privacy-preserving threat analysis using Ollama
5. **Multi-Channel Alerts**: Email, Slack, webhooks
6. **PIR/SIR Classification**: Structured intelligence requirements
7. **Enterprise Security**: JWT auth, RBAC, audit logs
8. **Production Ready**: Docker Compose deployment, monitoring included
9. **Scalable**: Microservice architecture, horizontal scaling support
10. **Offline Capable**: Local LLM, cached enrichment data

## Technology Choices

- **FastAPI**: Modern, fast Python web framework with auto-docs
- **React + TypeScript**: Type-safe frontend development
- **Celery**: Reliable distributed task queue
- **Ollama**: Local LLM deployment (privacy & cost)
- **Docker Compose**: Simple deployment and orchestration
- **PostgreSQL**: Reliable relational database
- **OpenSearch**: Open-source Elasticsearch alternative
- **Prometheus + Grafana**: Industry-standard monitoring
