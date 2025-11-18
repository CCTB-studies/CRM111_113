# CWE-434: Unrestricted Upload of File with Dangerous Type

This Django project demonstrates CWE-434 (Unrestricted Upload of File with Dangerous Type), including both vulnerable and secure implementations for educational purposes.

## Project Overview

This educational project showcases:
- **Vulnerable Implementation**: A file upload system without proper validation
- **Attack Scenarios**: Demonstrations of how unrestricted file uploads can be exploited

## Project Structure

```
cwe434/
├── cew434app/          # Main Django application
│   ├── views.py        # Vulnerable file upload implementation
│   ├── forms.py        # Form definitions
│   ├── models.py       # Database models
│   └── urls.py         # URL routing
├── cwe434/             # Project settings
├── templates/          # HTML templates
├── media/uploads/      # Uploaded files directory
├── attack_files/       # Sample attack files
├── docs/               # Project documentation
│   ├── phase-1-project-setup.md
│   ├── phase-2-vulnerable-implementation.md
│   └── phase-3-attack-scenarios.md
└── manage.py           # Django management script
```

## Setup Instructions

### Prerequisites
- Python 3.8 or higher
- pip (Python package manager)

### Installation

1. Clone the repository:
```bash
git clone <repository-url>
cd cwe434
```

2. Create a virtual environment:
```bash
python -m venv venv
```

3. Activate the virtual environment:
   - Windows: `venv\Scripts\activate`
   - Linux/Mac: `source venv/bin/activate`

4. Install dependencies:
```bash
pip install django pillow python-magic-bin
```

5. Run migrations:
```bash
python manage.py migrate
```

6. Create a superuser (optional):
```bash
python manage.py createsuperuser
```

7. Run the development server:
```bash
python manage.py runserver
```

8. Access the application at `http://127.0.0.1:8000/`

## Features

### Vulnerable Implementation
- Basic file upload without validation
- No file type restrictions
- No file size limits
- Demonstrates security risks

## Security Warnings

⚠️ **WARNING**: This project contains intentionally vulnerable code for educational purposes.

- Do NOT deploy the vulnerable implementation in production
- Use only in isolated, controlled environments
- The vulnerable code demonstrates security flaws and should not be used as a template

## Documentation

Detailed documentation is available in the `docs/` directory:
- Phase 1: Project Setup
- Phase 2: Vulnerable Implementation
- Phase 3: Attack Scenarios

## Learning Objectives

- Understand CWE-434 vulnerabilities
- Recognize security risks in file upload systems
- Analyze attack vectors and exploitation techniques

## Contributing

This is an educational project. If you find issues or have suggestions for improvement, please submit an issue or pull request.

## License

This project is for educational purposes only.

## References

- [CWE-434: Unrestricted Upload of File with Dangerous Type](https://cwe.mitre.org/data/definitions/434.html)
- [OWASP File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)
- [Django Security Documentation](https://docs.djangoproject.com/en/stable/topics/security/)
