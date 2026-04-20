// Live alerts via WebSocket
let alertWs = null;
let reconnectAttempts = 0;
const MAX_RECONNECT_ATTEMPTS = 5;

function initAlertWebSocket() {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${protocol}//${window.location.host}/ws/alerts`;
    
    alertWs = new WebSocket(wsUrl);
    
    alertWs.onopen = function() {
        console.log('Alert WebSocket connected');
        reconnectAttempts = 0;
    };
    
    alertWs.onmessage = function(event) {
        try {
            const alert = JSON.parse(event.data);
            showNotification(alert);
            refreshSessions();
        } catch (e) {
            console.error('Error parsing alert:', e);
        }
    };
    
    alertWs.onerror = function(error) {
        console.error('Alert WebSocket error:', error);
    };
    
    alertWs.onclose = function() {
        console.log('Alert WebSocket connection closed');
        if (reconnectAttempts < MAX_RECONNECT_ATTEMPTS) {
            reconnectAttempts++;
            const delay = Math.min(1000 * Math.pow(2, reconnectAttempts), 30000);
            setTimeout(initAlertWebSocket, delay);
        }
    };
}

// Show notification for new alert
// Update showNotification function to handle object display
function showNotification(alert) {
    const notification = document.createElement('div');
    notification.className = 'alert-notification';
    
    const confidence = (alert.confidence * 100).toFixed(1);
    
    // Handle mitigation display
    let mitigationText = '';
    if (alert.mitigation) {
        if (typeof alert.mitigation === 'object') {
            mitigationText = JSON.stringify(alert.mitigation).substring(0, 100);
        } else {
            mitigationText = String(alert.mitigation).substring(0, 100);
        }
    } else {
        mitigationText = 'Click to analyze';
    }
    
    notification.innerHTML = `
        <div class="notification-header">
            <span class="notification-title">🚨 New Security Alert</span>
            <span class="notification-close" onclick="this.parentElement.parentElement.remove()">×</span>
        </div>
        <div class="notification-body">
            <div><strong>Vulnerability:</strong> ${escapeHtml(alert.vulnerability)}</div>
            <div><strong>Confidence:</strong> <span class="confidence-${getConfidenceClass(alert.confidence)}">${confidence}%</span></div>
            <div class="notification-mitigation">${escapeHtml(mitigationText)}${mitigationText.length >= 100 ? '...' : ''}</div>
        </div>
    `;
    
    document.body.appendChild(notification);
    
    // Auto-remove after 8 seconds
    setTimeout(() => {
        if (notification.parentElement) {
            notification.style.animation = 'slideOut 0.3s ease';
            setTimeout(() => notification.remove(), 300);
        }
    }, 8000);
}

// Refresh sessions list
function refreshSessions() {
    if (typeof loadSessions === 'function') {
        loadSessions();
    }
}

// Get confidence class
function getConfidenceClass(confidence) {
    if (confidence >= 0.8) return 'high';
    if (confidence >= 0.5) return 'medium';
    return 'low';
}

// Escape HTML helper
function escapeHtml(unsafe) {
    if (!unsafe) return '';
    return String(unsafe)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

// Initialize on page load
document.addEventListener('DOMContentLoaded', () => {
    initAlertWebSocket();
});

// Add CSS animations
const style = document.createElement('style');
style.textContent = `
    @keyframes slideOut {
        from {
            transform: translateX(0);
            opacity: 1;
        }
        to {
            transform: translateX(100%);
            opacity: 0;
        }
    }
    
    .notification-action {
        background: #58a6ff;
        color: white;
        border: none;
        border-radius: 4px;
        padding: 8px 16px;
        margin-top: 10px;
        cursor: pointer;
        font-size: 12px;
        font-weight: 600;
        width: 100%;
        transition: background 0.2s;
    }
    
    .notification-action:hover {
        background: #388bfd;
    }
    
    .notification-confidence.high { color: #f85149; }
    .notification-confidence.medium { color: #f0883e; }
    .notification-confidence.low { color: #d29922; }
    
    .empty-state {
        text-align: center;
        color: #8b949e;
        padding: 40px 20px;
    }
    
    .empty-state p {
        margin-bottom: 8px;
        font-size: 14px;
    }
    
    .empty-state small {
        font-size: 12px;
        opacity: 0.7;
    }
    
    .method-badge {
        background: rgba(88, 166, 255, 0.1);
        color: #58a6ff;
        padding: 2px 6px;
        border-radius: 4px;
        font-size: 11px;
        font-weight: 600;
    }
    
    .example-questions {
        color: #8b949e;
        font-style: italic;
        margin-top: 10px;
        padding-top: 10px;
        border-top: 1px solid #30363d;
    }
    @keyframes slideOut {
    from {
        transform: translateX(0);
        opacity: 1;
    }
    to {
        transform: translateX(100%);
        opacity: 0;
    }
}

/* Confidence colors in notifications */
.confidence-high { color: #f85149; }
.confidence-medium { color: #f0883e; }
.confidence-low { color: #d29922; }
`;

document.head.appendChild(style);
