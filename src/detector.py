import re
from patterns import XSS_PATTERNS, SQL_PATTERNS, SHELL_PATTERNS

def detect_patterns(script):
    """Enhanced vulnerability detection with improved pattern matching"""
    matches = []
    found_types = set()

    # Remove ONLY comments (preserve string literals)
    cleaned_script = re.sub(r'//.*?$|/\*.*?\*/', '', script, flags=re.MULTILINE|re.DOTALL)
    
    # Check Shell Injection patterns first (most critical)
    for pattern in SHELL_PATTERNS:
        if re.search(pattern, cleaned_script, re.IGNORECASE):
            matches.append(('Shell', pattern))
            found_types.add('Shell')

    # Check SQL Injection patterns second (medium severity)
    for pattern in SQL_PATTERNS:
        if re.search(pattern, cleaned_script, re.IGNORECASE):
            matches.append(('SQL', pattern))
            found_types.add('SQL')

    # Check XSS patterns last (least severe)
    for pattern in XSS_PATTERNS:
        if re.search(pattern, cleaned_script, re.IGNORECASE):
            matches.append(('XSS', pattern))
            found_types.add('XSS')

    return matches, found_types

def calculate_severity_and_tier(found_types):
    """Enhanced severity calculation with multiple pattern support"""
    if not found_types:
        return 0, "Clean"
    
    # Check for Shell Injection first (Level 3 - High Severity)
    if 'Shell' in found_types:
        return 3, "Critical"
    
    # Check for SQL Injection second (Level 2 - Medium Severity)
    if 'SQL' in found_types:
        return 2, "High"
    
    # Check for XSS Injection last (Level 1 - Low Severity)
    if 'XSS' in found_types:
        return 1, "Medium"
    
    return 1, "Medium"  # Default to Medium if no pattern is found
