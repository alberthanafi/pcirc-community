<!-- Copyright (c) 2026 Hanafi Mohd Radi. All rights reserved. -->
<!-- PCIRC - Property & Configuration Inventory Resource Center -->

# PCIRC

**Property & Configuration Inventory Resource Center**

PCIRC v1.4.0 Community Edition is a public-safe Flask-based asset and configuration inventory management system.

## Features

- Asset and configuration inventory management
- Role-based user access
- Audit and login history structure
- Responsive web interface
- Public-safe package with no production documents, images, logos, uploads, or asset data

## Demo Users

Use the existing demo users database for local testing. Change passwords before any deployment.

- `admin` / existing demo password from the original package
- `superuser` / existing demo password from the original package
- `technician` / existing demo password from the original package
- `viewer` / existing demo password from the original package

## Installation

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

## License

Copyright (c) 2026 Hanafi Mohd Radi. All rights reserved.
