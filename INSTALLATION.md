# Installation Guide

## Prerequisites

- Docker & Docker Compose v2.0+
- 16GB RAM (minimum), 32GB recommended
- 50GB free disk space
- (Optional) NVIDIA GPU for faster LLM inference

## Quick Start

### 1. Clone the Repository

```bash
cd "c:\Users\amosa\OneDrive\Bureau\CMU  Africa\PS_work\CTI Artefactor"
```

### 2. Configure Environment

Copy the example environment file and configure it:

```bash
copy .env.example .env
```

Edit `.env` and configure:
- Database passwords (change all `changeme` values)
- API keys (optional but recommended)
- Email/Slack settings for alerting
- Organization context

### 3. Start the Platform

```bash
docker-compose up -d
```

This will start all services:
- PostgreSQL (port 5432)
- Redis (port 6379)
- OpenSearch (port 9200)
- Qdrant (port 6333)
- Neo4j (ports 7474, 7687)
- Ollama (port 11434)
- Backend API (port 8000)
- Frontend (port 3000)
- Prometheus (port 9090)
- Grafana (port 3001)

### 4. Initialize LLM Model

Download the LLM model for local threat analysis:

```bash
docker-compose exec ollama ollama pull llama3.1:8b
```

Alternative models:
- `mistral:7b` - Faster, slightly less accurate
- `qwen2.5:7b` - Good for technical analysis
- `llama3.1:70b` - More accurate (requires significant RAM/GPU)

### 5. Access the Platform

- **Frontend**: http://localhost:3000
- **API Documentation**: http://localhost:8000/api/docs
- **Grafana**: http://localhost:3001 (admin/admin)
- **Neo4j Browser**: http://localhost:7474

Default credentials:
- Username: `admin@tip.local`
- Password: `changeme`

**⚠️ Change default passwords immediately in production!**

### 6. Trigger Initial Feed Collection

```bash
docker-compose exec backend python -c "from app.tasks.feed_tasks import collect_all_feeds; collect_all_feeds()"
```

## Configuration

### API Keys (Optional but Recommended)

Add these to your `.env` file:

```env
# Threat Intelligence
VIRUSTOTAL_API_KEY=your_key_here
ABUSEIPDB_API_KEY=your_key_here

# For MISP integration
MISP_URL=https://your-misp-instance
MISP_API_KEY=your_misp_key
```

### Email Alerting

Configure SMTP settings in `.env`:

```env
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your_email@gmail.com
SMTP_PASSWORD=your_app_password
```

For Gmail, create an [App Password](https://support.google.com/accounts/answer/185833).

### Slack Alerting

1. Create a Slack Incoming Webhook:
   - Go to https://api.slack.com/apps
   - Create a new app
   - Add Incoming Webhooks feature
   - Copy the webhook URL

2. Add to `.env`:
```env
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/YOUR/WEBHOOK/URL
```

### Organization Context

Update these settings to improve relevance scoring:

```env
ORG_NAME=Your Organization
ORG_COUNTRIES=Rwanda,Kenya,Uganda
ORG_TECH_STACK=Strapi,Node.js,PostgreSQL,Docker,Nginx,MinIO,Python,React
ORG_DOMAINS=example.com,example.org
ORG_CRITICAL_ASSETS=production-db,auth-service,payment-gateway
```

## Verification

Check that all services are running:

```bash
docker-compose ps
```

All services should show status "Up".

Check logs:

```bash
# All services
docker-compose logs -f

# Specific service
docker-compose logs -f backend
docker-compose logs -f celery-worker
```

## Troubleshooting

### OpenSearch fails to start

OpenSearch requires vm.max_map_count to be increased:

**Windows (WSL2):**
```bash
wsl -d docker-desktop
sysctl -w vm.max_map_count=262144
```

### Ollama model download fails

Manually download the model:
```bash
docker-compose exec ollama ollama pull llama3.1:8b
```

### Database connection errors

Ensure PostgreSQL is fully started:
```bash
docker-compose restart backend celery-worker
```

### Port conflicts

If ports are already in use, modify `docker-compose.yml` to use different ports.

## Next Steps

1. **Configure Feeds**: Review and enable/disable feeds in the Admin panel
2. **Set Alert Thresholds**: Adjust `ALERT_*_THRESHOLD` values in `.env`
3. **Schedule Reports**: Configure automated reports
4. **Set up RBAC**: Create user accounts with appropriate roles
5. **Configure Backup**: Set up automated database backups

## Monitoring

Access Grafana dashboards:
- http://localhost:3001
- Username: admin
- Password: (from GRAFANA_PASSWORD in .env)

Pre-configured dashboards show:
- Feed collection metrics
- Alert statistics
- API performance
- System resource usage

## Updates

To update the platform:

```bash
git pull
docker-compose pull
docker-compose up -d
```

## Backup

Backup critical data:

```bash
# Backup PostgreSQL
docker-compose exec postgres pg_dump -U tip_user tip_db > backup.sql

# Backup volumes
docker-compose stop
docker run --rm -v tip_postgres_data:/data -v $(pwd):/backup ubuntu tar czf /backup/postgres_backup.tar.gz /data
```

## Support

For issues and questions:
- Check logs: `docker-compose logs`
- Review [Documentation](docs/)
- Open an issue on GitHub
