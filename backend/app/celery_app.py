"""
Celery application for background tasks
"""
from celery import Celery
from celery.schedules import crontab
import logging

from app.core.config import settings

logger = logging.getLogger(__name__)

# Create Celery app
celery_app = Celery(
    "tip",
    broker=settings.REDIS_URL,
    backend=settings.REDIS_URL
)

# Configure Celery
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_time_limit=3600,  # 1 hour
    task_soft_time_limit=3300,  # 55 minutes
)

# Import tasks
from app.tasks import feed_tasks, enrichment_tasks, recommendation_tasks

# Configure periodic tasks
celery_app.conf.beat_schedule = {
    "collect-feeds-every-24-hours": {
        "task": "app.tasks.feed_tasks.collect_all_feeds",
        "schedule": crontab(minute=0, hour=0),  # Every 24 hours at 00:00 UTC
    },
    "enrich-pending-items": {
        "task": "app.tasks.enrichment_tasks.enrich_pending_items",
        "schedule": crontab(minute="*/30"),  # Every 30 minutes
    },
    # Runs 10 min after the daily feed collection to correlate new findings
    "generate-recommendations-daily": {
        "task": "app.tasks.recommendation_tasks.generate_recommendations",
        "schedule": crontab(minute=10, hour=0),
    },
}

if __name__ == "__main__":
    celery_app.start()
