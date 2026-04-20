from google import genai
from google.genai import types
import traceback

class GeminiClient:
    def __init__(self, api_key):
        try:
            print(f"Initializing Gemini client with API key: {api_key[:5]}...")
            self.client = genai.Client(api_key=api_key)
            print("Gemini client initialized successfully")
        except Exception as e:
            print(f"Error initializing Gemini client: {e}")
            print(traceback.format_exc())
            self.client = None

    def generate_mitigation(self, vulnerability, request):
        if not self.client:
            return "Chat service is not available. Please check your Gemini API key configuration."
        
        try:
            prompt = f"""

You are a cybersecurity expert.

A vulnerability has been detected.

Type: {vulnerability}

Request Data:
{request}

Provide:

1. Explanation
2. Mitigation
3. Remediation
4. Prevention
"""

            response = self.client.models.generate_content(
                model="gemini-2.5-flash",  # Using the faster flash model
                contents=prompt
            )
            return response.text
            
        except Exception as e:
            print(f"Error generating mitigation: {e}")
            return f"Error generating response: {str(e)}"
