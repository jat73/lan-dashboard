from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from typing import List, Optional
from pydantic import BaseModel
import uvicorn

# Import the logic from our service file
from scanner_service import scan_network

app = FastAPI(title="LAN Discovery API")

# Configure CORS for development (frontend will run on different port)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class DeviceData(BaseModel):
    ip: str
    hostname: str
    mac: str
    vendor: str
    device: str
    https: bool
    http: bool
    server: str
    title: str
    redirect: str

@app.get("/api/devices", response_model=List[DeviceData])
async def get_devices():
    """Returns a list of all discovered devices on the local network."""
    # Calling our scanner logic
    results = scan_network()
    return results

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
