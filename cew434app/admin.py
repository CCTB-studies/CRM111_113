from django.contrib import admin
from .models import UploadedFile


@admin.register(UploadedFile)
class UploadedFileAdmin(admin.ModelAdmin):
    list_display = ('original_filename', 'uploaded_at', 'file')
    list_filter = ('uploaded_at',)
    search_fields = ('original_filename',)
    readonly_fields = ('uploaded_at',)
