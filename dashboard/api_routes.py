from fastapi import APIRouter
from alerts.session_manager import session_manager
from chat_agent.chat_service import chat

router = APIRouter()


@router.get("/sessions")
def sessions():
    return session_manager.get_sessions()


@router.get("/session/{session_id}")
def session(session_id: str):
    return session_manager.get_session(session_id)


@router.post("/chat")
def chat_api(data: dict):

    session_id = data["session_id"]
    message = data["message"]

    response = chat(session_id, message)

    return {"response": response}
