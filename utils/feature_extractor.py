# utils/feature_extractor.py
import re
import math

# SQL Injection indicators
SQL_KEYWORDS = [
    "select", "union", "drop", "insert", "update",
    "delete", "--", "or", "and", "where", "from",
    "' or '", "' or 1", "or 1=1", "'--", "';--"
]

# XSS indicators
XSS_PATTERNS = [
    "<script", "</script", "javascript:", "onerror=", 
    "onload=", "onclick=", "onmouseover=", "alert(", 
    "prompt(", "confirm(", "<img", "<svg", "<iframe",
    "&lt;script", "&lt;img", "&#60;script"
]

# Special characters that indicate attacks
SPECIAL_CHARS = ["'", '"', '<', '>', '(', ')', ';', '--', '=', '+', '%']

def extract_features(request):
    """
    Extract features from request for ML detection
    Returns a list of numerical features
    """
    
    # Get URL and parameters
    url = request.get("url", "")
    params = str(request.get("params", ""))
    method = request.get("method", "GET")
    
    # Combine URL and params for analysis
    payload = url + " " + params
    payload_lower = payload.lower()
    
    features = []
    
    # 1. Basic length features
    features.append(len(payload))  # Total length
    features.append(len(params))    # Params length
    
    # 2. SQL injection specific features
    sql_count = 0
    for keyword in SQL_KEYWORDS:
        if keyword in payload_lower:
            sql_count += payload_lower.count(keyword)
    features.append(sql_count)  # SQL keyword count
    
    # 3. XSS specific features
    xss_count = 0
    for pattern in XSS_PATTERNS:
        if pattern in payload_lower:
            xss_count += payload_lower.count(pattern)
    features.append(xss_count)  # XSS pattern count
    
    # 4. Special character counts
    features.append(payload.count("'"))   # Single quotes
    features.append(payload.count('"'))   # Double quotes
    features.append(payload.count("<"))   # Less than
    features.append(payload.count(">"))   # Greater than
    features.append(payload.count("("))   # Open parenthesis
    features.append(payload.count(")"))   # Close parenthesis
    features.append(payload.count(";"))   # Semicolon
    features.append(payload.count("="))   # Equals
    features.append(payload.count("--"))  # SQL comment
    features.append(payload.count("%"))   # URL encoding
    
    # 5. Character diversity features
    # Ratio of special chars to total length
    special_count = sum(payload.count(c) for c in SPECIAL_CHARS)
    features.append(special_count)  # Total special chars
    if len(payload) > 0:
        features.append(special_count / len(payload))  # Special char ratio
    else:
        features.append(0)
    
    # 6. HTML tag detection (XSS specific)
    has_html_tags = 1 if re.search(r'<[^>]+>', payload) else 0
    features.append(has_html_tags)
    
    # 7. JavaScript event detection (XSS specific)
    has_js_events = 1 if re.search(r'on\w+\s*=', payload_lower) else 0
    features.append(has_js_events)
    
    # 8. SQL comment detection
    has_sql_comments = 1 if re.search(r'--|#|\/\*', payload) else 0
    features.append(has_sql_comments)
    
    # 9. Method type (POST vs GET)
    features.append(1 if method == "POST" else 0)
    
    # 10. URL encoding percentage
    url_encoded_count = len(re.findall(r'%[0-9A-Fa-f]{2}', payload))
    features.append(url_encoded_count)
    
    return features

# For debugging - print feature explanations
def explain_features(request):
    """Print explanation of features for debugging"""
    features = extract_features(request)
    feature_names = [
        "total_length", "params_length", "sql_keywords", "xss_patterns",
        "single_quotes", "double_quotes", "less_than", "greater_than",
        "open_paren", "close_paren", "semicolon", "equals", "sql_comment",
        "percent", "special_chars_total", "special_ratio", "has_html_tags",
        "has_js_events", "has_sql_comments", "is_post", "url_encoded"
    ]
    
    print("\nFeature Analysis:")
    for name, value in zip(feature_names, features):
        print(f"  {name:20}: {value}")
    return features
