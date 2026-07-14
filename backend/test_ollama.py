#!/usr/bin/env python3
"""
Test Ollama connection
"""
import asyncio
import httpx
import sys

async def test_ollama():
    """Test Ollama API"""
    ollama_url = "http://ollama:11434"
    model = "qwen2.5:1.5b"
    
    print(f"Testing Ollama at {ollama_url}")
    print(f"Model: {model}")
    print("-" * 60)
    
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            # Test 1: Check if Ollama is running
            print("\n1. Checking Ollama service...")
            try:
                response = await client.get(f"{ollama_url}/")
                print(f"   ✓ Ollama is responding: {response.status_code}")
            except Exception as e:
                print(f"   ✗ Failed to connect: {e}")
                return
            
            # Test 2: List models
            print("\n2. Listing available models...")
            try:
                response = await client.get(f"{ollama_url}/api/tags")
                if response.status_code == 200:
                    models = response.json()
                    print(f"   ✓ Found {len(models.get('models', []))} models:")
                    for m in models.get('models', []):
                        print(f"     - {m.get('name')}")
                else:
                    print(f"   ✗ Failed: {response.status_code}")
            except Exception as e:
                print(f"   ✗ Failed: {e}")
            
            # Test 3: Generate with the model
            print(f"\n3. Testing generation with {model}...")
            try:
                payload = {
                    "model": model,
                    "prompt": "Say hello in one word.",
                    "stream": False,
                    "options": {
                        "num_predict": 10,
                        "temperature": 0.3
                    }
                }
                print(f"   Payload: {payload}")
                
                response = await client.post(
                    f"{ollama_url}/api/generate",
                    json=payload,
                    timeout=60
                )
                
                print(f"   Status: {response.status_code}")
                print(f"   Response: {response.text[:200]}")
                
                if response.status_code == 200:
                    data = response.json()
                    print(f"   ✓ Generated: {data.get('response', '')}")
                else:
                    print(f"   ✗ Failed: {response.status_code}")
                    print(f"   Error: {response.text}")
                    
            except Exception as e:
                print(f"   ✗ Failed: {e}")
                import traceback
                traceback.print_exc()
    
    except Exception as e:
        print(f"\nFatal error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    asyncio.run(test_ollama())
