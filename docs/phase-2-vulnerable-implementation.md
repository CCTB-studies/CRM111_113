# Phase 2: Vulnerable Implementation

## Overview
This phase implements the vulnerable file upload functionality. The implementation intentionally lacks proper security controls to demonstrate CWE-434 (Unrestricted Upload of File with Dangerous Type).

## Simple Architecture
- **One page** for file upload and results display
- **One view** to handle both GET (show form) and POST (process upload)
- **One template** for the entire interface
- **One form** with minimal validation (intentionally weak)

## Step 1: Create the Upload Form

### File: `cew434app/forms.py`

Create a simple form with NO file type validation:

```python
from django import forms

class VulnerableFileUploadForm(forms.Form):
    """
    VULNERABLE: No file type validation
    Accepts any file type without restrictions
    """
    file = forms.FileField(
        label='Select a file to upload',
        help_text='Upload any file (no restrictions)',
        required=True
    )
    
    # No clean methods
    # No validators
    # This is intentionally vulnerable
```

## Step 2: Create the View

### File: `cew434app/views.py`

Implement a single view that handles upload and display:

```python
from django.shortcuts import render
from django.conf import settings
from .forms import VulnerableFileUploadForm
from .models import UploadedFile
import os

def upload_file_view(request):
    """
    VULNERABLE file upload view
    - No file type checking
    - No content validation
    - No filename sanitization
    - Stores files in web-accessible directory
    """
    uploaded_file = None
    file_info = None
    execution_result = None
    
    if request.method == 'POST':
        form = VulnerableFileUploadForm(request.POST, request.FILES)
        if form.is_valid():
            uploaded = request.FILES['file']
            
            # VULNERABLE: Save with original filename, no validation
            file_instance = UploadedFile(
                file=uploaded,
                original_filename=uploaded.name
            )
            file_instance.save()
            
            # Collect file information
            file_path = file_instance.file.path
            file_url = file_instance.file.url
            file_extension = os.path.splitext(uploaded.name)[1].lower()
            
            file_info = {
                'name': uploaded.name,
                'size': uploaded.size,
                'content_type': uploaded.content_type,
                'extension': file_extension,
                'path': file_path,
                'url': file_url,
                'id': file_instance.id,
            }
            
            # Check if file is potentially executable
            dangerous_extensions = ['.py', '.pyw', '.exe', '.bat', '.cmd', 
                                   '.sh', '.ps1', '.html', '.htm', '.js', 
                                   '.php', '.jsp', '.asp', '.aspx']
            
            if file_extension in dangerous_extensions:
                file_info['is_dangerous'] = True
                file_info['danger_level'] = 'HIGH'
                
                # Demonstrate execution risk for Python files
                if file_extension in ['.py', '.pyw']:
                    file_info['execution_note'] = (
                        f"This Python file could be executed with: "
                        f"python {file_path}"
                    )
            else:
                file_info['is_dangerous'] = False
                file_info['danger_level'] = 'UNKNOWN'
            
            uploaded_file = file_instance
    else:
        form = VulnerableFileUploadForm()
    
    # Get recent uploads
    recent_uploads = UploadedFile.objects.all().order_by('-uploaded_at')[:10]
    
    context = {
        'form': form,
        'uploaded_file': uploaded_file,
        'file_info': file_info,
        'recent_uploads': recent_uploads,
    }
    
    return render(request, 'upload.html', context)
```

## Step 3: Create App URLs

### File: `cew434app/urls.py`

Create URL routing for the app:

```python
from django.urls import path
from . import views

app_name = 'cew434app'

urlpatterns = [
    path('', views.upload_file_view, name='upload'),
]
```

## Step 4: Create the Template

### File: `templates/upload.html`

Create a single-page interface with upload form and results:

```html
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CWE-434: Unrestricted File Upload - Vulnerable Demo</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            padding: 20px;
        }
        
        .container {
            max-width: 900px;
            margin: 0 auto;
        }
        
        .header {
            background: white;
            padding: 30px;
            border-radius: 10px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.3);
            margin-bottom: 20px;
        }
        
        .header h1 {
            color: #d32f2f;
            margin-bottom: 10px;
        }
        
        .header p {
            color: #666;
            line-height: 1.6;
        }
        
        .warning {
            background: #fff3cd;
            border-left: 4px solid #ffc107;
            padding: 15px;
            margin-bottom: 20px;
            border-radius: 5px;
        }
        
        .warning strong {
            color: #856404;
        }
        
        .upload-section {
            background: white;
            padding: 30px;
            border-radius: 10px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.3);
            margin-bottom: 20px;
        }
        
        .upload-section h2 {
            margin-bottom: 20px;
            color: #333;
        }
        
        .form-group {
            margin-bottom: 20px;
        }
        
        .form-group label {
            display: block;
            margin-bottom: 8px;
            font-weight: 600;
            color: #555;
        }
        
        .form-group input[type="file"] {
            width: 100%;
            padding: 10px;
            border: 2px dashed #ccc;
            border-radius: 5px;
            cursor: pointer;
        }
        
        .form-group input[type="file"]:hover {
            border-color: #667eea;
        }
        
        .btn {
            background: #667eea;
            color: white;
            padding: 12px 30px;
            border: none;
            border-radius: 5px;
            cursor: pointer;
            font-size: 16px;
            font-weight: 600;
            transition: background 0.3s;
        }
        
        .btn:hover {
            background: #5568d3;
        }
        
        .result-section {
            background: white;
            padding: 30px;
            border-radius: 10px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.3);
            margin-bottom: 20px;
        }
        
        .success {
            background: #d4edda;
            border-left: 4px solid #28a745;
            padding: 15px;
            margin-bottom: 20px;
            border-radius: 5px;
        }
        
        .danger {
            background: #f8d7da;
            border-left: 4px solid #dc3545;
            padding: 15px;
            margin-bottom: 20px;
            border-radius: 5px;
        }
        
        .file-info {
            background: #f8f9fa;
            padding: 20px;
            border-radius: 5px;
            margin-top: 15px;
        }
        
        .file-info-item {
            padding: 8px 0;
            border-bottom: 1px solid #dee2e6;
        }
        
        .file-info-item:last-child {
            border-bottom: none;
        }
        
        .file-info-item strong {
            display: inline-block;
            width: 150px;
            color: #495057;
        }
        
        .badge {
            display: inline-block;
            padding: 4px 12px;
            border-radius: 12px;
            font-size: 12px;
            font-weight: 600;
        }
        
        .badge-danger {
            background: #dc3545;
            color: white;
        }
        
        .badge-warning {
            background: #ffc107;
            color: #000;
        }
        
        .badge-success {
            background: #28a745;
            color: white;
        }
        
        .recent-uploads {
            background: white;
            padding: 30px;
            border-radius: 10px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.3);
        }
        
        .recent-uploads h3 {
            margin-bottom: 15px;
            color: #333;
        }
        
        .upload-list {
            list-style: none;
        }
        
        .upload-list li {
            padding: 10px;
            border-bottom: 1px solid #eee;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }
        
        .upload-list li:last-child {
            border-bottom: none;
        }
        
        .upload-list a {
            color: #667eea;
            text-decoration: none;
        }
        
        .upload-list a:hover {
            text-decoration: underline;
        }
        
        code {
            background: #f4f4f4;
            padding: 2px 6px;
            border-radius: 3px;
            font-family: 'Courier New', monospace;
            color: #d32f2f;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔓 CWE-434: Unrestricted File Upload Vulnerability</h1>
            <p>This is a <strong>vulnerable implementation</strong> for educational purposes. It demonstrates how unrestricted file uploads can be exploited.</p>
        </div>
        
        <div class="warning">
            <strong>⚠️ Warning:</strong> This application is intentionally vulnerable. It accepts ANY file type without validation. Do NOT use this code in production!
        </div>
        
        <div class="upload-section">
            <h2>Upload File</h2>
            <form method="post" enctype="multipart/form-data">
                {% csrf_token %}
                <div class="form-group">
                    {{ form.file.label_tag }}
                    {{ form.file }}
                    <small style="color: #666; display: block; margin-top: 5px;">
                        {{ form.file.help_text }}
                    </small>
                </div>
                <button type="submit" class="btn">Upload File</button>
            </form>
        </div>
        
        {% if file_info %}
        <div class="result-section">
            <h2>Upload Result</h2>
            
            <div class="success">
                <strong>✓ File uploaded successfully!</strong>
            </div>
            
            {% if file_info.is_dangerous %}
            <div class="danger">
                <strong>⚠️ DANGER:</strong> This file type is potentially dangerous and could be executed on the server!
                <br><br>
                <strong>Risk Level:</strong> <span class="badge badge-danger">{{ file_info.danger_level }}</span>
            </div>
            {% endif %}
            
            <div class="file-info">
                <h3>File Information</h3>
                <div class="file-info-item">
                    <strong>Filename:</strong> {{ file_info.name }}
                </div>
                <div class="file-info-item">
                    <strong>Size:</strong> {{ file_info.size }} bytes
                </div>
                <div class="file-info-item">
                    <strong>Content Type:</strong> {{ file_info.content_type }}
                </div>
                <div class="file-info-item">
                    <strong>Extension:</strong> 
                    <code>{{ file_info.extension }}</code>
                    {% if file_info.is_dangerous %}
                        <span class="badge badge-danger">DANGEROUS</span>
                    {% endif %}
                </div>
                <div class="file-info-item">
                    <strong>Stored Path:</strong> <code>{{ file_info.path }}</code>
                </div>
                <div class="file-info-item">
                    <strong>Accessible URL:</strong> 
                    <a href="{{ file_info.url }}" target="_blank">{{ file_info.url }}</a>
                </div>
                
                {% if file_info.execution_note %}
                <div class="file-info-item" style="background: #fff3cd; padding: 15px; margin-top: 15px; border-radius: 5px;">
                    <strong>⚠️ Execution Risk:</strong><br>
                    <code style="display: block; margin-top: 10px; background: white; padding: 10px;">
                        {{ file_info.execution_note }}
                    </code>
                </div>
                {% endif %}
            </div>
        </div>
        {% endif %}
        
        {% if recent_uploads %}
        <div class="recent-uploads">
            <h3>Recent Uploads (Last 10)</h3>
            <ul class="upload-list">
                {% for upload in recent_uploads %}
                <li>
                    <span>
                        <a href="{{ upload.file.url }}" target="_blank">{{ upload.original_filename }}</a>
                    </span>
                    <span style="color: #999; font-size: 14px;">
                        {{ upload.uploaded_at|date:"Y-m-d H:i:s" }}
                    </span>
                </li>
                {% endfor %}
            </ul>
        </div>
        {% endif %}
    </div>
</body>
</html>
```

## Step 5: Register Model in Admin (Optional)

### File: `cew434app/admin.py`

```python
from django.contrib import admin
from .models import UploadedFile

@admin.register(UploadedFile)
class UploadedFileAdmin(admin.ModelAdmin):
    list_display = ('original_filename', 'uploaded_at', 'file')
    list_filter = ('uploaded_at',)
    search_fields = ('original_filename',)
    readonly_fields = ('uploaded_at',)
```

## Vulnerability Checklist

This implementation contains the following vulnerabilities:

- [ ] **No file type validation** - Accepts any file extension
- [ ] **No content validation** - Doesn't check actual file content
- [ ] **No filename sanitization** - Uses original filename
- [ ] **Files stored in web-accessible directory** - MEDIA_ROOT is publicly accessible
- [ ] **No size limits** - Can upload extremely large files
- [ ] **Direct file serving** - Django serves uploaded files directly
- [ ] **No virus scanning** - Malware could be uploaded
- [ ] **Predictable file paths** - Easy to guess file locations
- [ ] **No access control** - Anyone can upload files
- [ ] **Execution risk** - Uploaded scripts could potentially be executed

## Testing the Implementation

1. **Start the server:**
   ```bash
   python manage.py runserver
   ```

2. **Access the application:**
   Visit `http://localhost:8000/`

3. **Test uploads:**
   - Upload a normal file (image, text)
   - Upload a Python file (.py)
   - Upload an HTML file (.html)
   - Upload an executable (.exe, .bat)

4. **Observe the behavior:**
   - All files are accepted
   - Dangerous file types are identified but not blocked
   - Files are accessible via direct URL
   - Original filenames are preserved

## Key Vulnerabilities Demonstrated

### 1. No File Type Restriction
```python
# VULNERABLE: Form accepts any file
file = forms.FileField()  # No validators
```

### 2. Original Filename Used
```python
# VULNERABLE: Uses original filename
def upload_to(instance, filename):
    return os.path.join('uploads', filename)  # filename not sanitized
```

### 3. Public Storage
```python
# VULNERABLE: Files stored in web-accessible location
MEDIA_ROOT = os.path.join(BASE_DIR, 'media')
MEDIA_URL = '/media/'  # Publicly accessible
```

### 4. Direct Serving
```python
# VULNERABLE: Django serves uploaded files directly
urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
```

## What Makes This Dangerous?

1. **Python file execution**: Uploaded .py files can be executed on the server
2. **HTML/JS injection**: Uploaded HTML files can execute XSS attacks
3. **Executable uploads**: .exe, .bat files can be downloaded and run by users
4. **Server-side includes**: Could include malicious server-side code
5. **Path traversal**: Filenames could include "../" to escape upload directory

## Next Phase

Proceed to **Phase 3: Attack Scenarios & Exploitation** to create malicious files and demonstrate how to exploit these vulnerabilities.
