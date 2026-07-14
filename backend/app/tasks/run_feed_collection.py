#!/usr/bin/env python3
"""
Standalone script to run feed collection without Celery
For testing purposes only - use Celery in production
"""
import asyncio
import logging
import sys
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from app.core.logging_config import setup_logging
from app.tasks.feed_tasks import _async_collect_all_feeds

# Setup logging
setup_logging()
logger = logging.getLogger(__name__)


async def main():
    """Main entry point"""
    try:
        logger.info("=" * 60)
        logger.info("Starting threat intelligence collection...")
        logger.info("=" * 60)
        
        await _async_collect_all_feeds()
        
        logger.info("=" * 60)
        logger.info("Collection completed successfully!")
        logger.info("=" * 60)
        
    except KeyboardInterrupt:
        logger.warning("Collection interrupted by user")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Collection failed: {e}", exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())
