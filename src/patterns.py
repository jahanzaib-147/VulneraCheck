# src/patterns.py

# XSS (Cross-Site Scripting) Patterns
XSS_PATTERNS = [
    # Basic XSS vectors
    r"<script.*?>",  # Basic <script> tag
    r"eval\s*\(",  # Eval function
    r"document\.(write|writeln|domain|cookie)",  # Document manipulation
    r"alert\s*\(",  # Alert function
    r"onerror\s*=",  # Event handler (onerror)
    r"src\s*=\s*['\"]javascript:",  # JavaScript in src attribute
    r"<iframe.*?>",  # <iframe> tag
    r"<img.*?onerror=.*?>",  # Image with onerror attribute
    r"<svg.*?>",  # SVG injection
    r"javascript:",  # JavaScript URIs
    
    # Advanced XSS techniques
    r"innerHTML\s*=",  # DOM-based XSS
    r"outerHTML\s*=",
    r"document\.createElement\(",  # Dynamic element creation
    r"setTimeout\(",  # Timeout function
    r"setInterval\(",  # Interval function
    r"location\.(href|hash|pathname|search)",  # Location redirection
    r"window\.open\(",  # Open new window
    r"document\.location\s*=",  # URL change
    r"document\.URL\s*=",
    r"document\.referrer",  # Referrer information
    r"base64_decode\(",  # Base64 decoding
    
    # DOM-based XSS
    r"document\.(URL|documentURI|referrer|cookie)",  # DOM properties used for XSS
    r"window\.name",  # window.name for DOM manipulation
    r"location\.(host|hostname|href|pathname|port|protocol|search)",  # Location properties
    
    # HTML5 vectors
    r"<video.*?>",  # HTML5 <video> tag
    r"<audio.*?>",  # HTML5 <audio> tag
    r"autofocus\s*onfocus\s*=",  # Focus event handlers
    r"onload\s*=",  # Load event handler
    
    # Special characters and encodings
    r"&#x?[0-9a-fA-F]+;",  # HTML encoded characters
    r"onmouseover\s*=",  # Event handler onmouseover
    r"onfocus\s*=",  # Event handler onfocus
    r"onload\s*=",  # Event handler onload
]

# SQL Injection Patterns
SQL_PATTERNS = [
    # SQL keywords
    r"\b(SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|TRUNCATE)\b",  # Common SQL keywords
    r"\b(UNION\s+ALL\s+SELECT|UNION\s+SELECT)\b",  # Union-based injection
    r"\b(EXEC|EXECUTE|EXEC SP_)\b",  # Exec/Execute functions
    
    # Tautologies and conditions
    r"\bOR\s+['\"]?['\"]?=['\"]?['\"]?\b",  # Always true tautologies
    r"\bOR\s+1=1\b",  # Classic OR 1=1 injection
    r"\bAND\s+1=1\b",  # Classic AND 1=1 injection
    
    # SQL Comments
    r"--",  # Single line comments
    r"#",  # Single line comments
    r"\/\*.*?\*\/",  # Multi-line comments
    
    # Database functions
    r"\b(CAST|CONVERT)\s*\(",  # CAST and CONVERT functions
    r"\b(LOAD_FILE|INTO\s+OUTFILE|INTO\s+DUMPFILE)\b",  # File access functions
    r"\b(WAITFOR\s+DELAY|SLEEP)\s*\(",  # Time-based delay functions
    r"\b(SYSOBJECTS|SYSCOLUMNS)\b",  # System tables
    
    # Schema exploration
    r"\b(INFORMATION_SCHEMA\.TABLES|INFORMATION_SCHEMA\.COLUMNS)\b",  # Information schema tables
    r"\b(pg_catalog|pg_tables|pg_stat_activity)\b",  # PostgreSQL tables
    
    # Error-based injection (blind)
    r"\b(CONVERT|CAST)\s*\(\s*int\b",  # Error-based injections with int casting
    
    # Blind SQL Injection (Boolean-based)
    r"AND\s+1=1\s*--",  # AND injection for boolean-based SQL injection
    r"OR\s+1=1\s*--",  # OR injection for boolean-based SQL injection
    r"AND\s+1=1#",  # AND injection with comment
    r"OR\s+1=1#",  # OR injection with comment
]

# Shell Injection Patterns
SHELL_PATTERNS = [
    # More precise shell command detection
    r"\b(system|popen|exec|shell_exec|passthru|proc_open|pcntl_exec|eval)\s*\(",  # Command execution functions
    r"\b(\./|\.\\\\|/|\\\\)\s*[a-zA-Z0-9_\-]+(\.exe|\.sh|\.bat)?\b",  # Local command execution
    
    # Avoid detecting a semicolon by itself unless it’s part of a more dangerous pattern
    r"\b(rm|del)\s+(-rf|-r|/s|/q)\b",  # Dangerous rm command
    r"\b(mv|move)\s+.*?\s+.*?[/\\]",  # Dangerous move command
    
    # Command chaining (only flag if multiple dangerous commands are chained together)
    r"\b;.*?(rm|del|chmod|curl|wget|nc|netcat)\b",  # Semicolon followed by dangerous commands

    # Reverse shell patterns, avoid false positives
    r"/bin/(ba)?sh\s+-i",  # Reverse shell pattern
    r"python\s+-c",  # Reverse shell pattern
]
