from collector.request_collector import RequestCollector
from ml_engine.inference_engine import InferenceEngine
from alerts.session_manager import SessionManager
from chat_agent.mitigation_generator import MitigationGenerator

collector = RequestCollector()
engine = InferenceEngine()
sessions = SessionManager()

chat = MitigationGenerator("GEMINI_API_KEY")


def process_request(log):

    request = collector.parse_request(log)

    alerts = engine.scan(request)

    for alert in alerts:

        session = sessions.create_session(alert)

        mitigation = chat.create_response(alert, request)

        print("ALERT SESSION")
        print(session)
        print(mitigation)
