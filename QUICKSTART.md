# Quick Start Guide

Get the Threat Intelligence Platform running in 5 minutes!

## Step 1: Configure Environment

```bash
# Copy environment template
copy .env.example .env

# Edit .env with your text editor
notepad .env
```

**Minimum required changes:**
```env
# Change all passwords!
POSTGRES_PASSWORD=your-secure-password
REDIS_PASSWORD=your-secure-password
NEO4J_PASSWORD=your-secure-password
JWT_SECRET=your-random-secret-key
```

## Step 2: Start Platform

```bash
docker-compose up -d
```

This downloads and starts all services. First run takes 5-10 minutes.

## Step 3: Download LLM Model

```bash
docker-compose exec ollama ollama pull llama3.1:8b
```

This downloads the AI model (~4GB). Takes 2-5 minutes depending on connection.

## Step 4: Access Dashboard

Open your browser to:
- **Dashboard**: http://localhost:3000
- **API Docs**: http://localhost:8000/api/docs

Login with:
- Username: `admin@tip.local`
- Password: `changeme`

## Step 5: Collect Threat Intelligence

Trigger initial collection:

```bash
docker-compose exec backend python -c "from app.tasks.feed_tasks import collect_all_feeds; collect_all_feeds()"
```

This collects from all configured sources and may take 5-10 minutes.

## Verify It's Working

Check the logs:

```bash
docker-compose logs -f backend celery-worker
```

You should see:
- Feed collection starting
- Items being normalized to STIX format
- Relevance scoring
- Alert generation

Check the dashboard at http://localhost:3000 to see collected threats!

## What's Next?

1. **Configure your organization context** in `.env`:
   ```env
   ORG_COUNTRIES=YourCountry
   ORG_TECH_STACK=YourTechStack
   ORG_DOMAINS=yourdomain.com
   ```

2. **Set up alerting**:
   - Email: Configure SMTP settings
   - Slack: Add webhook URL

3. **Add API keys** (optional but recommended):
   - VirusTotal
   - AbuseIPDB
   - MISP instance

4. **Schedule automatic collection** (already configured):
   - Runs every 6 hours by default
   - Modify `FEED_COLLECTION_SCHEDULE` in `.env` to change

## Troubleshooting

**Services won't start?**
```bash
docker-compose ps  # Check status
docker-compose logs backend  # Check logs
```

**Dashboard not loading?**
```bash
docker-compose logs frontend
```

**Can't connect to database?**
```bash
docker-compose restart backend celery-worker
```

**OpenSearch fails?**
```bash
# Increase vm.max_map_count (Windows WSL2)
wsl -d docker-desktop
sysctl -w vm.max_map_count=262144
```

## Stop the Platform

```bash
docker-compose down
```

## Reset Everything

```bash
docker-compose down -v  # WARNING: Deletes all data!
docker-compose up -d
```

## Getting Help

- Check `INSTALLATION.md` for detailed setup
- Check `PROJECT_STRUCTURE.md` for architecture
- Review logs: `docker-compose logs -f`
- Check health: http://localhost:8000/health
