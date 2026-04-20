// Chat functionality
let currentSessionId = null;
let ws = null;
let autoRefreshInterval = null;
let refreshAttempts = 0;

// Initialize WebSocket connection
function initWebSocket() {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${protocol}//${window.location.host}/ws/chat`;
    
    console.log('Connecting to WebSocket:', wsUrl);
    ws = new WebSocket(wsUrl);
    
    ws.onopen = function() {
        console.log('WebSocket connected');
        refreshAttempts = 0;
    };
    
    ws.onmessage = function(event) {
        const data = JSON.parse(event.data);
        if (data.type === 'message') {
            appendMessage(data.message, 'assistant');
        }
    };
    
    ws.onerror = function(error) {
        console.error('WebSocket error:', error);
    };
    
    ws.onclose = function() {
        console.log('WebSocket connection closed');
        // Attempt to reconnect after 3 seconds
        setTimeout(initWebSocket, 3000);
    };
}

// Load sessions list
async function loadSessions() {
    console.log('Loading sessions...');
    try {
        const response = await fetch('/api/sessions');
        if (!response.ok) {
            throw new Error(`HTTP error! status: ${response.status}`);
        }
        const sessions = await response.json();
        console.log('Sessions loaded:', Object.keys(sessions).length);
        displaySessions(sessions);
        refreshAttempts = 0;
    } catch (error) {
        console.error('Error loading sessions:', error);
        refreshAttempts++;
        if (refreshAttempts < 5) {
            setTimeout(loadSessions, 2000);
        }
    }
}

// Display sessions in sidebar
function displaySessions(sessions) {
    const sessionsList = document.getElementById('sessions-list');
    if (!sessionsList) {
        console.error('Sessions list element not found');
        return;
    }
    
    sessionsList.innerHTML = '';
    
    // Convert sessions object to array and sort by time (newest first)
    const sessionsArray = Object.values(sessions).sort((a, b) => 
        new Date(b.time) - new Date(a.time)
    );
    
    console.log('Displaying sessions:', sessionsArray.length);
    
    if (sessionsArray.length === 0) {
        sessionsList.innerHTML = `
            <div class="empty-state">
                <p>No security alerts yet</p>
                <small>Alerts will appear here when detected</small>
            </div>
        `;
        return;
    }
    
    sessionsArray.forEach(session => {
        const sessionEl = document.createElement('div');
        sessionEl.className = `session-item ${currentSessionId === session.id ? 'active' : ''}`;
        sessionEl.onclick = (e) => {
            e.preventDefault();
            loadSession(session.id);
        };
        
        const time = new Date(session.time).toLocaleString();
        const confidence = (session.confidence * 100).toFixed(1);
        
        // Handle payload display - ensure it's a string
        let previewText = '';
        if (session.payload) {
            if (typeof session.payload === 'object') {
                previewText = JSON.stringify(session.payload).substring(0, 50);
            } else {
                previewText = String(session.payload).substring(0, 50);
            }
        } else {
            previewText = session.url.substring(0, 50);
        }
        
        sessionEl.innerHTML = `
            <div class="session-header">
                <span class="session-vuln">${escapeHtml(session.vulnerability)}</span>
                <span class="session-time">${time}</span>
            </div>
            <div class="session-details">
                <span class="session-ip">IP: ${escapeHtml(session.ip)}</span>
                <span class="session-confidence ${getConfidenceClass(session.confidence)}">
                    ${confidence}% confidence
                </span>
            </div>
            <div class="session-preview">
                ${escapeHtml(previewText)}${previewText.length >= 50 ? '...' : ''}
            </div>
        `;
        
        sessionsList.appendChild(sessionEl);
    });
}

// Load specific session
async function loadSession(sessionId) {
    if (!sessionId) return;
    
    console.log('Loading session:', sessionId);
    currentSessionId = sessionId;
    
    try {
        const response = await fetch(`/api/session/${sessionId}`);
        if (!response.ok) {
            throw new Error(`HTTP error! status: ${response.status}`);
        }
        const session = await response.json();
        console.log('Session loaded:', session);
        
        // Update UI - remove active class from all sessions
        document.querySelectorAll('.session-item').forEach(el => {
            el.classList.remove('active');
        });
        
        // Add active class to current session
        const activeSession = Array.from(document.querySelectorAll('.session-item')).find(
            el => el.innerHTML.includes(sessionId)
        );
        if (activeSession) {
            activeSession.classList.add('active');
        }
        
        // Display session info
        displaySessionInfo(session);
        
        // Load chat history
        displayChatHistory(session.messages || []);
        
        // Enable chat input
        const chatInput = document.getElementById('chat-input');
        const sendButton = document.getElementById('send-button');
        if (chatInput) chatInput.disabled = false;
        if (sendButton) sendButton.disabled = false;
        
        // Focus on input
        if (chatInput) chatInput.focus();
        
    } catch (error) {
        console.error('Error loading session:', error);
        alert('Failed to load session. Check console for details.');
    }
}

// Display session information with multiple alerts
function displaySessionInfo(session) {
    const infoDiv = document.getElementById('session-info');
    if (!infoDiv) return;
    
    const confidence = (session.confidence * 100).toFixed(1);
    
    // Handle payload display
    let payloadDisplay = 'No payload detected';
    if (session.payload) {
        if (typeof session.payload === 'object') {
            payloadDisplay = JSON.stringify(session.payload, null, 2);
        } else {
            payloadDisplay = String(session.payload);
        }
    }
    
    // Generate HTML for all detected alerts
    let alertsHtml = '';
    if (session.all_alerts && session.all_alerts.length > 0) {
        alertsHtml = '<div class="all-alerts"><h4>All Detected Threats:</h4>';
        session.all_alerts.forEach((alert, index) => {
            const alertConfidence = (alert.confidence * 100).toFixed(1);
            const isPrimary = alert.vulnerability === session.vulnerability;
            alertsHtml += `
                <div class="alert-item ${isPrimary ? 'primary-alert' : ''}">
                    <span class="alert-vuln">${escapeHtml(alert.vulnerability)}</span>
                    <span class="alert-confidence confidence-${getConfidenceClass(alert.confidence)}">
                        ${alertConfidence}%
                    </span>
                    ${isPrimary ? '<span class="primary-badge">Primary</span>' : ''}
                </div>
            `;
        });
        alertsHtml += '</div>';
    }
    
    infoDiv.innerHTML = `
        <div class="session-detail-card">
            <h3>Attack Details</h3>
            ${alertsHtml}
            <div class="detail-grid">
                <div class="detail-item">
                    <span class="detail-label">Primary Vulnerability:</span>
                    <span class="detail-value vulnerability-badge">${escapeHtml(session.vulnerability)}</span>
                </div>
                <div class="detail-item">
                    <span class="detail-label">Confidence:</span>
                    <span class="detail-value confidence-${getConfidenceClass(session.confidence)}">
                        ${confidence}%
                    </span>
                </div>
                <div class="detail-item">
                    <span class="detail-label">Method:</span>
                    <span class="detail-value method-badge">${escapeHtml(session.method || 'GET')}</span>
                </div>
                <div class="detail-item">
                    <span class="detail-label">Source IP:</span>
                    <span class="detail-value">${escapeHtml(session.ip)}</span>
                </div>
                <div class="detail-item full-width">
                    <span class="detail-label">Target URL:</span>
                    <div class="url-value">${escapeHtml(session.url)}</div>
                </div>
                <div class="detail-item full-width">
                    <span class="detail-label">Payload:</span>
                    <pre class="payload-value">${escapeHtml(payloadDisplay)}</pre>
                </div>
            </div>
        </div>
    `;
}
// Display chat history
function displayChatHistory(messages) {
    const chatHistory = document.getElementById('chat-history');
    if (!chatHistory) return;
    
    chatHistory.innerHTML = '';
    
    if (!messages || messages.length === 0) {
        // Show welcome message with suggestions
        const welcomeDiv = document.createElement('div');
        welcomeDiv.className = 'message welcome-message';
        welcomeDiv.innerHTML = `
            <div class="message-avatar">🤖</div>
            <div class="message-content">
                <strong>Security Analyst Assistant</strong>
                <p>I'm here to help you analyze this security alert. You can ask me about:</p>
                <ul>
                    <li>How this attack works</li>
                    <li>Potential impact and risk assessment</li>
                    <li>Step-by-step mitigation</li>
                    <li>Code fixes and best practices</li>
                    <li>Prevention strategies</li>
                </ul>
            </div>
        `;
        chatHistory.appendChild(welcomeDiv);
    } else {
        messages.forEach(msg => {
            appendMessage(msg.content, msg.role);
        });
    }
    
    // Scroll to bottom
    chatHistory.scrollTop = chatHistory.scrollHeight;
}

// Append message to chat
function appendMessage(content, role) {
    const chatHistory = document.getElementById('chat-history');
    if (!chatHistory) return;
    
    const messageDiv = document.createElement('div');
    messageDiv.className = `message ${role}-message`;
    
    // Format the message with proper line breaks and scrolling
    const formattedContent = formatMessage(content);
    
    messageDiv.innerHTML = `
        <div class="message-avatar">${role === 'user' ? '👤' : '🤖'}</div>
        <div class="message-content" style="max-height: 500px; overflow-y: auto;">${formattedContent}</div>
    `;
    
    chatHistory.appendChild(messageDiv);
    chatHistory.scrollTop = chatHistory.scrollHeight;
}

// Format message with markdown-like syntax
function formatMessage(content) {
    if (!content) return '';
    
    // Escape HTML first
    let formatted = escapeHtml(content);
    
    // Format code blocks
    formatted = formatted.replace(/```(\w+)?\n([\s\S]*?)```/g, function(match, language, code) {
        const lang = language ? ` class="language-${language}"` : '';
        return `<pre><code${lang}>${code.trim()}</code></pre>`;
    });
    
    // Format inline code
    formatted = formatted.replace(/`([^`\n]+)`/g, '<code>$1</code>');
    
    // Format paragraphs
    const paragraphs = formatted.split(/\n\n+/);
    formatted = paragraphs.map(p => {
        if (p.trim() && !p.startsWith('<')) {
            return `<p>${p.replace(/\n/g, ' ')}</p>`;
        }
        return p;
    }).join('');
    
    return formatted;
}

// Send message
async function sendMessage() {
    const input = document.getElementById('chat-input');
    const message = input.value.trim();
    
    if (!message || !currentSessionId) return;
    
    // Clear input
    input.value = '';
    adjustTextareaHeight(input);
    
    // Show user message
    appendMessage(message, 'user');
    
    // Show typing indicator
    const typingIndicator = document.getElementById('typing-indicator');
    if (typingIndicator) typingIndicator.style.display = 'flex';
    
    try {
        console.log('Sending to /api/chat...'); // Add debug log
        const response = await fetch('/api/chat', {  // Make sure this is /api/chat
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                session_id: currentSessionId,
                message: message
            })
        });
        
        console.log('Response status:', response.status); // Add debug log
        
        if (!response.ok) {
            const errorText = await response.text();
            console.error('Error response:', errorText);
            throw new Error(`HTTP error! status: ${response.status}`);
        }
        
        const data = await response.json();
        console.log('Response data received'); // Add debug log
        
        // Hide typing indicator
        if (typingIndicator) typingIndicator.style.display = 'none';
        
        // Show assistant response
        if (data.response) {
            appendMessage(data.response, 'assistant');
        }
        
    } catch (error) {
        console.error('Error sending message:', error);
        if (typingIndicator) typingIndicator.style.display = 'none';
        appendMessage('Sorry, I encountered an error. Please try again. (Check console for details)', 'assistant');
    }
}
// Adjust textarea height
function adjustTextareaHeight(textarea) {
    textarea.style.height = 'auto';
    textarea.style.height = Math.min(textarea.scrollHeight, 150) + 'px';
}

// Handle Enter key
function handleKeyPress(event) {
    if (event.key === 'Enter' && !event.shiftKey) {
        event.preventDefault();
        sendMessage();
    }
}

// Utility function to escape HTML
function escapeHtml(unsafe) {
    if (!unsafe) return '';
    return String(unsafe)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

// Get confidence class
function getConfidenceClass(confidence) {
    if (confidence >= 0.8) return 'high';
    if (confidence >= 0.5) return 'medium';
    return 'low';
}

// Initialize on page load
document.addEventListener('DOMContentLoaded', () => {
    console.log('Chat.js initialized');
    initWebSocket();
    loadSessions();
    
    // Set up textarea auto-resize
    const textarea = document.getElementById('chat-input');
    if (textarea) {
        textarea.addEventListener('input', () => adjustTextareaHeight(textarea));
    }
    
    // Auto-refresh sessions every 10 seconds
    if (autoRefreshInterval) clearInterval(autoRefreshInterval);
    autoRefreshInterval = setInterval(loadSessions, 10000);
});

// Clean up on page unload
window.addEventListener('beforeunload', () => {
    if (autoRefreshInterval) {
        clearInterval(autoRefreshInterval);
    }
    if (ws) {
        ws.close();
    }
});
