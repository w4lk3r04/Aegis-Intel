"""
Base feed collector with common functionality
"""
from abc import ABC, abstractmethod
from typing import List, Dict, Any, Optional
import httpx
import logging
from datetime import datetime

logger = logging.getLogger(__name__)


class BaseFeedCollector(ABC):
    """Base class for all feed collectors"""
    
    def __init__(self, feed_source: Dict[str, Any]):
        self.feed_source = feed_source
        self.name = feed_source.get("name", "Unknown")
        self.url = feed_source.get("url")
        self.api_key = feed_source.get("api_key")
        self.config = feed_source.get("config", {})
        
        self.headers = {
            "User-Agent": "TIP-Platform/1.0",
            "Accept": "application/json"
        }
        
        if self.api_key:
            self.headers["Authorization"] = f"Bearer {self.api_key}"
    
    @abstractmethod
    async def collect(self) -> List[Dict[str, Any]]:
        """
        Collect threat intelligence from the source
        Returns: List of raw threat intelligence items
        """
        pass
    
    async def fetch_json(self, url: str, timeout: int = 30) -> Optional[Dict]:
        """Helper to fetch JSON data from URL"""
        try:
            async with httpx.AsyncClient() as client:
                response = await client.get(
                    url,
                    headers=self.headers,
                    timeout=timeout,
                    follow_redirects=True
                )
                response.raise_for_status()
                return response.json()
        except httpx.HTTPError as e:
            logger.error(f"HTTP error fetching {url}: {e}")
            return None
        except Exception as e:
            logger.error(f"Error fetching {url}: {e}")
            return None
    
    async def fetch_text(self, url: str, timeout: int = 30) -> Optional[str]:
        """Helper to fetch text data from URL"""
        try:
            async with httpx.AsyncClient() as client:
                response = await client.get(
                    url,
                    headers=self.headers,
                    timeout=timeout,
                    follow_redirects=True
                )
                response.raise_for_status()
                return response.text
        except httpx.HTTPError as e:
            logger.error(f"HTTP error fetching {url}: {e}")
            return None
        except Exception as e:
            logger.error(f"Error fetching {url}: {e}")
            return None
    
    def log_collection(self, items_count: int, success: bool = True, error: str = None):
        """Log collection results"""
        if success:
            logger.info(f"[{self.name}] Collected {items_count} items")
        else:
            logger.error(f"[{self.name}] Collection failed: {error}")
