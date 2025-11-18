# Phase 1: Project Setup & Configuration

## Overview
This phase covers the initial Django project setup for the CWE-434 (Unrestricted Upload of File with Dangerous Type) simulation. The project will be kept simple with a single page to upload files and demonstrate whether they can be executed or not.

## Project Structure
```
cwe434/
├── cwe434/                 # Main project directory
│   ├── __init__.py
│   ├── settings.py         # Project settings
│   ├── urls.py            # Main URL configuration
│   └── wsgi.py
├── cew434app/             # Application for file upload simulation
│   ├── migrations/
│   ├── __init__.py
│   ├── admin.py
│   ├── apps.py
│   ├── models.py          # File upload model
│   ├── views.py           # Upload view and file display
│   ├── urls.py            # App URL routing
│   └── forms.py           # Upload form
├── templates/             # HTML templates
│   └── upload.html        # Single page for upload and results
├── media/                 # Uploaded files directory (vulnerable location)
│   └── uploads/
├── static/                # Static files (CSS, JS)
├── docs/                  # Documentation phases
├── manage.py
└── requirements.txt
```

## Step 1: Verify Django Installation

Check if Django is installed:
```bash
python -m django --version
```

If not installed, install Django:
```bash
pip install django
```

## Step 2: Project Already Created

The project `cwe434` has already been created and the app `cew434app` exists.

## Step 3: Configure Settings

### Update `cwe434/settings.py`

Add the app to INSTALLED_APPS:
```python
INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'cew434app',  # Add our app
]
```

Configure media files (where uploads will be stored):
```python
import os

# Media files configuration
MEDIA_URL = '/media/'
MEDIA_ROOT = os.path.join(BASE_DIR, 'media')
```

Configure templates directory:
```python
TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [os.path.join(BASE_DIR, 'templates')],  # Add this
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]
```

For development, update:
```python
DEBUG = True
ALLOWED_HOSTS = ['localhost', '127.0.0.1']
```

## Step 4: Configure URLs

### Main project URLs (`cwe434/urls.py`)
```python
from django.contrib import admin
from django.urls import path, include
from django.conf import settings
from django.conf.urls.static import static

urlpatterns = [
    path('admin/', admin.site.urls),
    path('', include('cew434app.urls')),  # Include app URLs
]

# Serve media files in development (VULNERABLE - intentional for demonstration)
if settings.DEBUG:
    urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
```

## Step 5: Create Basic Model

### File Upload Model (`cew434app/models.py`)
```python
from django.db import models
import os

def upload_to(instance, filename):
    # Vulnerable: uses original filename without sanitization
    return os.path.join('uploads', filename)

class UploadedFile(models.Model):
    file = models.FileField(upload_to=upload_to)
    uploaded_at = models.DateTimeField(auto_now_add=True)
    original_filename = models.CharField(max_length=255)
    
    def __str__(self):
        return self.original_filename
```

## Step 6: Run Initial Migration

Create database tables:
```bash
python manage.py makemigrations
python manage.py migrate
```

## Step 7: Create Superuser (Optional)

For admin access:
```bash
python manage.py createsuperuser
```

## Step 8: Create Directory Structure

Create necessary directories:
```bash
mkdir templates
mkdir media
mkdir media\uploads
mkdir static
mkdir docs
```

## Step 9: Test Server

Run the development server:
```bash
python manage.py runserver
```

Visit `http://localhost:8000/` to verify the setup.

## Configuration Checklist

- [x] Django project created
- [x] App `cew434app` created
- [ ] Settings.py configured (INSTALLED_APPS, MEDIA_ROOT, TEMPLATES)
- [ ] Main URLs configured
- [ ] Model created for file uploads
- [ ] Migrations applied
- [ ] Directory structure created
- [ ] Server runs successfully

## Key Points for CWE-434 Simulation

1. **MEDIA_ROOT in project directory**: Files are stored in a location accessible by the web server
2. **Original filename preserved**: No sanitization or randomization
3. **Direct media serving**: Django serves uploaded files directly in DEBUG mode
4. **No file type restrictions**: Model accepts any file type
5. **Simple single-page design**: One page handles upload and displays results

## Security Notes

⚠️ **This configuration is intentionally vulnerable for educational purposes**:
- Files are stored in web-accessible directory
- No file type validation
- Original filenames are preserved
- Direct serving of uploaded files
- Debug mode enabled

**DO NOT use this configuration in production environments.**

## Next Phase

Proceed to **Phase 2: Vulnerable Implementation** to create the upload form, views, and templates.
