# Threat Management API

A backend REST API to manage and track security threats for client assets.

## Tech Stack
- Python
- FastAPI
- MongoDB
- Motor

## Features
- Create new security threats
- List threats with filters
- Update threat status
- Get threat summary by severity

## API Endpoints
- POST /threats
- GET /threats
- PUT /threats/{threat_id}
- GET /threats/summary/{client_id}

## How to Run
pip install -r requirements.txt
uvicorn main:app --reload

## Swagger UI
http://127.0.0.1:8000/docs
