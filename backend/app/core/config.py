"""
Application configuration
"""
from pydantic_settings import BaseSettings
from typing import List, Optional
import os


class Settings(BaseSettings):
    # Application
    PROJECT_NAME: str = "Threat Intelligence Platform"
    VERSION: str = "1.0.0"
    ENVIRONMENT: str = "development"
    DEBUG: bool = True
    
    # API
    API_V1_STR: str = "/api/v1"
    
    # Security
    JWT_SECRET: str
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24 * 7  # 7 days
    
    # CORS
    CORS_ORIGINS: List[str] = ["http://localhost:3000", "http://localhost:8000"]
    ALLOWED_HOSTS: List[str] = ["localhost", "127.0.0.1"]
    
    # Database
    DATABASE_URL: str
    
    # Redis
    REDIS_URL: str
    
    # OpenSearch
    OPENSEARCH_URL: str
    OPENSEARCH_VERIFY_SSL: bool = False
    
    # Qdrant
    QDRANT_URL: str
    QDRANT_API_KEY: str
    QDRANT_COLLECTION_NAME: str = "threat_intel"
    
    # Neo4j
    NEO4J_URL: str
    NEO4J_USER: str
    NEO4J_PASSWORD: str
    
    # Ollama
    OLLAMA_URL: str
    OLLAMA_MODEL: str = "qwen2.5:1.5b"
    
    # External APIs
    VIRUSTOTAL_API_KEY: Optional[str] = None
    ABUSEIPDB_API_KEY: Optional[str] = None
    HAVEIBEENPWNED_API_KEY: Optional[str] = None
    
    # Email Configuration
    SMTP_HOST: Optional[str] = None
    SMTP_PORT: int = 587
    SMTP_USER: Optional[str] = None
    SMTP_PASSWORD: Optional[str] = None
    SMTP_FROM: str = "noreply@tip.local"
    
    # Slack
    SLACK_WEBHOOK_URL: Optional[str] = None
    
    # Organization Context
    ORG_NAME: str = "Your Organization"
    ORG_COUNTRIES: str = "Rwanda,Kenya,Uganda"
    ORG_TECH_STACK: str = "Strapi,Node.js,PostgreSQL,Docker,Nginx,MinIO,Python,React"
    ORG_DOMAINS: str = "example.com"
    ORG_CRITICAL_ASSETS: str = "production-db,auth-service"
    
    # Feed Collection
    FEED_COLLECTION_SCHEDULE: str = "0 0 * * *"  # Every 24 hours (midnight UTC)
    
    # Alert Thresholds
    ALERT_CRITICAL_THRESHOLD: int = 80
    ALERT_HIGH_THRESHOLD: int = 60
    ALERT_MEDIUM_THRESHOLD: int = 40
    
    # Rate Limiting
    RATE_LIMIT_PER_MINUTE: int = 60
    
    class Config:
        env_file = ".env"
        case_sensitive = True


settings = Settings()
