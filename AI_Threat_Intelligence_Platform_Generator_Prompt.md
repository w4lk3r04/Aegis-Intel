# AI Threat Intelligence Platform Generator Prompt

## Objective

Design and implement a production-ready, self-hosted **AI Threat
Intelligence Platform (TIP)** that automates threat intelligence
collection, normalization, enrichment, relevance scoring,
classification, storage, and alerting.

The platform must be deployable on a local server using Docker Compose
and expose REST APIs for integration.

## Functional Architecture

1.  Feed Collection Layer

-   OSINT: AlienVault OTX, MISP, CISA, ENISA, AfricaCERT
-   Vulnerabilities: NVD, OSV.dev, GitHub Advisories, Exploit-DB
-   Dark Web: Flare, Ransomware.live, Ransomwatch
-   Regulatory: CIPESA, AfricaCERT, government gazettes
-   Breach: HaveIBeenPwned, DeHashed (configurable)

Support REST, RSS, TAXII 2.1, STIX 2.1 and scheduled polling.

2.  Normalization Convert all feeds into STIX 2.1 objects. Normalize
    timestamps, languages, IOC types, ATT&CK IDs, CVEs, CVSS, vendors
    and countries. Deduplicate identical indicators while preserving
    source attribution and confidence.

3.  AI Correlation & Relevance Maintain organization context:

-   Organization profile
-   Countries of operation
-   Technology stack (Strapi, Node.js, PostgreSQL, Docker, Nginx, MinIO,
    Python, React)
-   Partners
-   Domains
-   Critical assets

For every intelligence item produce: - Executive summary - Technical
summary - Relevance score (0-100) - Confidence - Business impact -
Likelihood - MITRE ATT&CK mapping - Recommended actions

4.  PIR/SIR Classification Automatically classify into: PIR-01..PIR-04
    SIR-01..SIR-06

Use rule-based logic plus LLM reasoning.

5.  Enrichment Integrate:

-   MITRE ATT&CK
-   CAPEC
-   CWE
-   EPSS
-   CISA KEV
-   GeoIP
-   WHOIS
-   VirusTotal (optional)
-   AbuseIPDB (optional)

6.  Alerting Generate Critical/High/Medium/Low alerts. Notify through:

-   Email
-   Slack
-   Webhooks Dashboard notifications.

7.  Storage Use PostgreSQL for structured data, OpenSearch for indexing,
    Qdrant for vectors, Neo4j for relationship graph.

8.  Dashboard Provide pages for:

-   Threat overview
-   Feeds
-   Alerts
-   CVEs
-   Threat actors
-   Campaigns
-   IOCs
-   Partners
-   Dark web
-   Regulatory
-   Reports
-   Settings

Include charts, filtering, ATT&CK heatmap and investigation timelines.

9.  REST API Expose CRUD/search endpoints for feeds, indicators, alerts,
    reports and AI analysis.

10. Security JWT authentication, RBAC, immutable audit logs, encrypted
    secrets, HTTPS, signed feed ingestion, rate limiting.

## Non-functional Requirements

-   Docker Compose deployment
-   Modular microservice architecture
-   Queue-based ingestion (Celery + Redis)
-   Horizontal scalability
-   Comprehensive logging
-   Prometheus/Grafana monitoring
-   Local LLM support (Ollama + Llama/Qwen/Mistral)
-   Offline-capable where possible

## Deliverables

Generate: - Architecture - Folder structure - Docker Compose - Backend
implementation (FastAPI) - Frontend (React + TypeScript) - Database
schemas - REST API - AI pipelines - Feed collectors - Tests -
Documentation - Installation guide - Sample data - CI/CD pipeline

Code should be production-ready, modular, documented and suitable for
future integration with enterprise SIEMs.
