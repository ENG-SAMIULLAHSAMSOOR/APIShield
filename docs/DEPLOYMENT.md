# APIShield Deployment Guide

## Local Installation

Python 3.12 is the validated Python version.

Windows PowerShell:

    python -m venv venv
    .\venv\Scripts\Activate.ps1
    python -m pip install -r requirements.txt

Generate a secure JWT secret:

    $env:APISHIELD_JWT_SECRET = (python -c "import secrets; print(secrets.token_hex(64))").Trim()

Start APIShield:

    python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000

Dashboard:

    http://127.0.0.1:8000

Retain the same securely stored JWT secret across normal
restarts. Changing it invalidates existing access tokens.

## Docker Deployment

Generate and configure APISHIELD_JWT_SECRET in the shell.

Build and start:

    docker compose up --build -d

Dashboard:

    http://127.0.0.1:8767

Stop:

    docker compose down

The Compose configuration uses a persistent named volume.
Do not remove the volume unless you intend to delete
the container's stored application data.

## Docker Networking

Container loopback is separate from host loopback.

The Windows laboratory services are not automatically
accessible through container localhost.

Basic scanner integration has been tested using isolated
laboratory servers inside the same container.

Host-target networking and Compose persistence require
additional validation.

## Security

Keep dashboard ports bound to localhost.
Do not publish vulnerable laboratory services.
Do not expose this release directly to the public internet.
