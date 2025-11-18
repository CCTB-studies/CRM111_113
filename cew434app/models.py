from django.db import models
import os


def upload_to(instance, filename):
    """
    VULNERABLE: Uses original filename without sanitization
    Stores files in predictable location
    """
    return os.path.join('uploads', filename)


class UploadedFile(models.Model):
    """
    VULNERABLE file upload model
    - No file type validation
    - No size restrictions
    - Original filename preserved
    - Public storage location
    """
    file = models.FileField(upload_to=upload_to)
    original_filename = models.CharField(max_length=255)
    uploaded_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        ordering = ['-uploaded_at']
    
    def __str__(self):
        return self.original_filename
