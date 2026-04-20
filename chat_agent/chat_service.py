from google import genai
from google.genai import types
from config.config import GEMINI_API_KEY
from alerts.session_manager import session_manager
import json
import traceback

print("=" * 50)
print("CHAT SERVICE INITIALIZING")
print("=" * 50)

# Configure Gemini with new SDK
print(f"API Key (first 10 chars): {GEMINI_API_KEY[:10]}...")

try:
    client = genai.Client(api_key=GEMINI_API_KEY)
    print("✅ Gemini client initialized successfully")
    
    # Test the client by listing available models
    try:
        models = client.models.list()
        print("✅ Available models for generateContent:")
        for model in models:
            if 'generateContent' in str(model.supported_actions):
                print(f"  📌 {model.name}")
    except Exception as e:
        print(f"Note: Could not list models: {e}")
        
except Exception as e:
    print(f"❌ Error initializing Gemini client: {e}")
    print(traceback.format_exc())
    client = None

print("=" * 50)

def chat(session_id, user_message):
    """Handle chat messages for a specific session"""
    
    print(f"\n📨 Chat request for session {session_id}")
    print(f"💬 Message: {user_message[:50]}...")
    
    # Get session
    session = session_manager.get_session(session_id)
    if not session:
        print(f"❌ Session {session_id} not found")
        return "Session not found. Please select a valid security alert session."
    
    # Check if API key is placeholder
    if GEMINI_API_KEY == "<api>" or GEMINI_API_KEY == "YOUR_ACTUAL_API_KEY_HERE":
        return "⚠️ Please configure your Gemini API key in config/config.py"
    
    # Check if client is available
    if client is None:
        return "❌ Chat service is not available. Check terminal for errors."
    
    # Extract session details
    vulnerability = session.get("vulnerability", "Unknown")
    url = session.get("url", "N/A")
    payload = session.get("payload", "")
    ip = session.get("ip", "N/A")
    confidence = session.get("confidence", 0.5)
    method = session.get("method", "GET")
    
    # Format payload
    if isinstance(payload, dict):
        payload_str = json.dumps(payload, indent=2)
    else:
        try:
            payload_obj = json.loads(payload) if payload else {}
            payload_str = json.dumps(payload_obj, indent=2)
        except:
            payload_str = str(payload) if payload else "No payload"
    
    # Build prompt
    prompt = f"""You are a senior cybersecurity expert. Analyze this security alert:

VULNERABILITY: {vulnerability}
CONFIDENCE: {confidence * 100:.1f}%
METHOD: {method}
URL: {url}
SOURCE IP: {ip}
PAYLOAD: {payload_str}

USER QUESTION: {user_message}

Provide a detailed, practical answer about this attack. Include:
1. How the attack works
2. Potential impact
3. Step-by-step mitigation
4. Code examples if relevant
5. Prevention strategies"""
    
    print(f"📤 Sending request to Gemini...")
    
    # Try available models from your list
    models_to_try = [
        "gemini-2.5-flash",
        "gemini-2.5-pro",
        "gemini-2.0-flash",
    ]
    
    last_error = None
    
    for model_name in models_to_try:
        try:
            print(f"🔄 Trying model: {model_name}")
            
            response = client.models.generate_content(
                model=model_name,
                contents=prompt,
                config=types.GenerateContentConfig(
                    temperature=0.3,
                    max_output_tokens=8192,
                )
            )
            
            print(f"✅ Success with model: {model_name}")
            
            ai_reply = response.text
            
            # Store in session
            session_manager.add_message(session_id, "user", user_message)
            session_manager.add_message(session_id, "assistant", ai_reply)
            
            return ai_reply
            
        except Exception as e:
            last_error = e
            print(f"❌ Failed with {model_name}: {type(e).__name__}: {str(e)}")
            continue
    
    # If all models failed
    return f"""❌ **Error: Could not generate response**

Your API key works but we couldn't find a compatible model. 
Available models from your account: gemini-2.5-flash, gemini-2.5-pro, etc.

Try this test to debug:

from google import genai
client = genai.Client(api_key='YOUR_KEY')
models = client.models.list()
for m in models:
    print(m.name)

Error details: {str(last_error)}
"""
