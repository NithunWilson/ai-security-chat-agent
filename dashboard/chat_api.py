from fastapi import APIRouter, HTTPException
from alerts.session_manager import session_manager
from chat_agent.chat_service import chat
from pydantic import BaseModel
import logging

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

router = APIRouter()

class ChatRequest(BaseModel):
    session_id: str
    message: str

@router.post("/chat")  # This will be mounted at /api/chat
async def chat_with_agent(request: ChatRequest):
    """Chat with the AI agent about a specific session"""
    logger.info(f"Chat API called - Session: {request.session_id}, Message: {request.message[:50]}...")
    
    try:
        # Call the chat function
        response = chat(request.session_id, request.message)
        
        logger.info(f"Chat API response received, length: {len(response) if response else 0}")
        return {"response": response}
    except Exception as e:
        logger.error(f"Error in chat API: {type(e).__name__}: {str(e)}")
        import traceback
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/sessions")  # This will be mounted at /api/sessions
def list_sessions():
    """List all chat sessions"""
    logger.info("List sessions API called")
    return session_manager.get_sessions()

@router.get("/sessions/search")
def search_sessions(query: str):
    """Search sessions by vulnerability type or payload"""
    logger.info(f"Searching sessions with query: {query}")
    return session_manager.search_sessions(query)
