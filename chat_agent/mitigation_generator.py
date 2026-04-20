from chat_agent.gemini_client import GeminiClient

class MitigationGenerator:

    def __init__(self, api_key):

        self.gemini = GeminiClient(api_key)

    def create_response(self, alert, request):

        mitigation = self.gemini.generate_mitigation(
            alert["vulnerability"],
            request
        )

        return mitigation
