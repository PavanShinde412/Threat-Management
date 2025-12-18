from fastapi import FastAPI, HTTPException
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel, Field
from typing import Optional
from datetime import datetime
from bson import ObjectId

app = FastAPI(title="Threat Management API")

MONGO_URL = "mongodb://localhost:27017"
client = AsyncIOMotorClient(MONGO_URL)
db = client.securitydb
threats_collection = db.threats


def threat_serializer(threat) -> dict:
    return {
        "id": str(threat["_id"]),
        "client_id": threat["client_id"],
        "asset": threat["asset"],
        "threat_type": threat["threat_type"],
        "severity": threat["severity"],
        "status": threat["status"],
        "confidence_score": threat["confidence_score"],
        "detected_at": threat["detected_at"]
    }


class ThreatCreate(BaseModel):
    client_id: int
    asset: str
    threat_type: str
    severity: str
    status: str
    confidence_score: float
    detected_at: Optional[datetime] = Field(default_factory=datetime.utcnow)


class ThreatUpdate(BaseModel):
    status: str


@app.post("/threats")
async def create_threat(threat: ThreatCreate):

    existing = await threats_collection.find_one({
        "client_id": threat.client_id,
        "asset": threat.asset,
        "threat_type": threat.threat_type,
        "status": "open"
    })

    if existing:
        return {"message": "Threat already exists", "threat_id": str(existing["_id"])}

    result = await threats_collection.insert_one(threat.dict())
    return {"message": "Threat created", "threat_id": str(result.inserted_id)}


@app.get("/threats")
async def get_threats(
    client_id: Optional[int] = None,
    severity: Optional[str] = None,
    status: Optional[str] = None
):
    query = {}
    if client_id is not None:
        query["client_id"] = client_id
    if severity:
        query["severity"] = severity
    if status:
        query["status"] = status

    threats = []
    async for threat in threats_collection.find(query):
        threats.append(threat_serializer(threat))

    return threats



@app.put("/threats/{threat_id}")
async def update_threat(threat_id: str, data: ThreatUpdate):
    result = await threats_collection.update_one(
        {"_id": ObjectId(threat_id)},
        {"$set": {"status": data.status}}
    )

    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Threat not found")

    return {"message": "Threat status updated"}


@app.get("/threats/summary/{client_id}")
async def threat_summary(client_id: int):
    pipeline = [
        {"$match": {"client_id": client_id}},
        {"$group": {"_id": "$severity", "count": {"$sum": 1}}}
    ]

    summary = {"low": 0, "medium": 0, "high": 0}
    total = 0

    async for doc in threats_collection.aggregate(pipeline):
        summary[doc["_id"]] = doc["count"]
        total += doc["count"]

    return {
        "total": total,
        "high": summary["high"],
        "medium": summary["medium"],
        "low": summary["low"]
    }
