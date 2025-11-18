from django.shortcuts import render


def mitigation_guide_view(request):
    """
    Display security mitigation guide for CWE-434
    Shows all steps needed to prevent unrestricted file upload vulnerabilities
    """
    
    mitigation_steps = [
        {
            'number': 1,
            'title': 'File Type Validation (Whitelist Approach)',
            'description': 'Only allow specific safe file types',
            'actions': [
                'Create a whitelist of allowed file extensions (e.g., .jpg, .png, .pdf, .txt)',
                'Reject any file that doesn\'t match the whitelist',
                'Use both extension AND content-type validation',
                'Never rely on client-provided MIME types alone'
            ],
            'severity': 'CRITICAL'
        },
        {
            'number': 2,
            'title': 'Content Validation (Magic Number Check)',
            'description': 'Verify file content matches its extension',
            'actions': [
                'Read file headers to detect actual file type (magic numbers)',
                'Compare detected type with file extension',
                'Reject files where content doesn\'t match extension',
                'Use libraries like python-magic or filetype for detection'
            ],
            'severity': 'HIGH'
        },
        {
            'number': 3,
            'title': 'Dangerous Content Scanning',
            'description': 'Detect malicious code patterns in uploaded files',
            'actions': [
                'Scan file content for <script> tags, JavaScript code',
                'Check for HTML/XML content in non-HTML files',
                'Look for executable code patterns',
                'Reject files containing suspicious patterns'
            ],
            'severity': 'HIGH'
        },
        {
            'number': 4,
            'title': 'Filename Sanitization',
            'description': 'Remove dangerous characters and randomize filenames',
            'actions': [
                'Strip path traversal characters (../, \\, etc.)',
                'Remove special characters and null bytes',
                'Generate random/unique filenames (UUIDs, hashes)',
                'Limit filename length to reasonable size'
            ],
            'severity': 'MEDIUM'
        },
        {
            'number': 5,
            'title': 'File Size Limits',
            'description': 'Enforce maximum file size restrictions',
            'actions': [
                'Set maximum file size (e.g., 5MB)',
                'Configure at application and web server level',
                'Reject oversized files before processing',
                'Prevent denial-of-service through large uploads'
            ],
            'severity': 'MEDIUM'
        },
        {
            'number': 6,
            'title': 'Secure File Storage',
            'description': 'Store files outside web root or with restricted access',
            'actions': [
                'Store files outside public web directories when possible',
                'Use date-based directory structure for organization',
                'Set proper file permissions (read-only for web server)',
                'Consider cloud storage (S3, Azure Blob) for separation'
            ],
            'severity': 'CRITICAL'
        },
        {
            'number': 7,
            'title': 'Secure File Serving',
            'description': 'Prevent browser execution of uploaded files',
            'actions': [
                'Serve files with Content-Disposition: attachment header',
                'Force download instead of inline display',
                'Set X-Content-Type-Options: nosniff header',
                'Implement Content Security Policy (CSP) headers'
            ],
            'severity': 'CRITICAL'
        },
        {
            'number': 8,
            'title': 'Authentication & Authorization',
            'description': 'Require authentication and implement access controls',
            'actions': [
                'Require user login for file uploads',
                'Implement role-based access control (RBAC)',
                'Users can only access their own uploaded files',
                'Admin approval for certain file types if needed'
            ],
            'severity': 'HIGH'
        },
        {
            'number': 9,
            'title': 'Rate Limiting',
            'description': 'Prevent abuse through upload restrictions',
            'actions': [
                'Limit uploads per user/IP address (e.g., 5 per minute)',
                'Implement total storage quotas per user',
                'Use caching or database to track upload frequency',
                'Block abusive users automatically'
            ],
            'severity': 'MEDIUM'
        },
        {
            'number': 10,
            'title': 'Virus/Malware Scanning',
            'description': 'Scan uploaded files for malicious content',
            'actions': [
                'Integrate antivirus scanning (ClamAV, etc.)',
                'Scan files before saving to storage',
                'Quarantine suspicious files for review',
                'Keep virus definitions updated'
            ],
            'severity': 'HIGH'
        },
        {
            'number': 11,
            'title': 'Logging & Monitoring',
            'description': 'Track and monitor file upload activities',
            'actions': [
                'Log all upload attempts (success and failures)',
                'Record username, IP address, filename, timestamp',
                'Alert on suspicious patterns (multiple failed uploads)',
                'Regular security audit of uploaded files'
            ],
            'severity': 'MEDIUM'
        },
        {
            'number': 12,
            'title': 'Security Headers',
            'description': 'Configure proper HTTP security headers',
            'actions': [
                'X-Frame-Options: DENY (prevent clickjacking)',
                'X-Content-Type-Options: nosniff (prevent MIME sniffing)',
                'Content-Security-Policy (restrict resource loading)',
                'Strict-Transport-Security for HTTPS'
            ],
            'severity': 'MEDIUM'
        }
    ]
    
    context = {
        'mitigation_steps': mitigation_steps,
        'total_steps': len(mitigation_steps),
    }
    
    return render(request, 'mitigation_guide.html', context)
