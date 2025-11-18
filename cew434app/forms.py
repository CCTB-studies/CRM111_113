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
