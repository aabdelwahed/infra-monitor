from fastapi import FastAPI, Header, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
import psycopg2
from pydantic import BaseModel
from typing import List, Optional
import os
import secrets

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

API_KEY = os.environ.get("API_KEY")
if not API_KEY:
    raise RuntimeError("API_KEY environment variable is not set!")

def verify_api_key(x_api_key: str = Header(...)):
    if not secrets.compare_digest(x_api_key, API_KEY):
        raise HTTPException(status_code=401, detail="Invalid API Key")

def get_db():
    return psycopg2.connect(
        dbname=os.environ["POSTGRES_DB"],
        user=os.environ["POSTGRES_USER"],
        password=os.environ["POSTGRES_PASSWORD"],
        host="db",
        connect_timeout=5
    )

with get_db() as conn:
    with conn.cursor() as cur:
        cur.execute("""CREATE TABLE IF NOT EXISTS host_metrics (id SERIAL PRIMARY KEY, hostname VARCHAR(255), cpu_load VARCHAR(50), memory_usage VARCHAR(50), critical_cves INT, high_cves INT, timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP);""")
        cur.execute("""CREATE TABLE IF NOT EXISTS script_reports (id SERIAL PRIMARY KEY, hostname VARCHAR(255), script_name VARCHAR(50), content TEXT, timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP);""")
        cur.execute("""CREATE TABLE IF NOT EXISTS disk_metrics (id SERIAL PRIMARY KEY, hostname VARCHAR(255), disk_total VARCHAR(50), disk_used VARCHAR(50), disk_free VARCHAR(50), disk_io_read VARCHAR(50), disk_io_write VARCHAR(50), timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP);""")
        cur.execute("""CREATE TABLE IF NOT EXISTS top_processes (id SERIAL PRIMARY KEY, hostname VARCHAR(255), pid INT, user_name VARCHAR(50), cpu_percent VARCHAR(20), mem_percent VARCHAR(20), command VARCHAR(255), timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP);""")
        cur.execute("""CREATE TABLE IF NOT EXISTS cve_details (id SERIAL PRIMARY KEY, hostname VARCHAR(255), cve_id VARCHAR(50), severity VARCHAR(20), description TEXT, timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP);""")
        cur.execute("""CREATE TABLE IF NOT EXISTS active_users (id SERIAL PRIMARY KEY, hostname VARCHAR(255), username VARCHAR(100), tty VARCHAR(50), source VARCHAR(100), timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP);""")
        cur.execute("""CREATE TABLE IF NOT EXISTS critical_services (id SERIAL PRIMARY KEY, hostname VARCHAR(255), service_name VARCHAR(100), status VARCHAR(50), timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP);""")
        
        cur.execute("CREATE INDEX IF NOT EXISTS idx_host_metrics_time ON host_metrics (hostname, timestamp DESC);")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_cve_host_severity ON cve_details (hostname, severity);")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_reports_lookup ON script_reports (hostname, script_name, timestamp DESC);")
        conn.commit()

class MetricPayload(BaseModel): hostname: str; cpu_load: str; memory_usage: str; critical_cves: int; high_cves: int
class ScriptReport(BaseModel): hostname: str; script_name: str; content: str
class DiskPayload(BaseModel): hostname: str; disk_total: str; disk_used: str; disk_free: str; disk_io_read: str; disk_io_write: str
class ProcessPayload(BaseModel): hostname: str; pid: int; user_name: str; cpu_percent: str; mem_percent: str; command: str
class CVEPayload(BaseModel): hostname: str; cve_id: str; severity: str; description: str
class ActiveUserPayload(BaseModel): hostname: str; username: str; tty: str; source: str
class ServicePayload(BaseModel): hostname: str; service_name: str; status: str

@app.post("/api/metrics", dependencies=[Depends(verify_api_key)])
def receive_metrics(payload: MetricPayload):
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO host_metrics (hostname, cpu_load, memory_usage, critical_cves, high_cves) VALUES (%s,%s,%s,%s,%s)", (payload.hostname, payload.cpu_load, payload.memory_usage, payload.critical_cves, payload.high_cves))
            conn.commit()
    return {"status": "ok"}

@app.post("/api/disk", dependencies=[Depends(verify_api_key)])
def receive_disk(payload: DiskPayload):
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO disk_metrics (hostname, disk_total, disk_used, disk_free, disk_io_read, disk_io_write) VALUES (%s,%s,%s,%s,%s,%s)", (payload.hostname, payload.disk_total, payload.disk_used, payload.disk_free, payload.disk_io_read, payload.disk_io_write))
            conn.commit()
    return {"status": "ok"}

@app.post("/api/processes", dependencies=[Depends(verify_api_key)])
def receive_processes(payload: List[ProcessPayload]):
    if not payload: return {"status": "ignored"}
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM top_processes WHERE hostname = %s", (payload[0].hostname,))
            for p in payload:
                cur.execute("INSERT INTO top_processes (hostname, pid, user_name, cpu_percent, mem_percent, command) VALUES (%s,%s,%s,%s,%s,%s)", (p.hostname, p.pid, p.user_name, p.cpu_percent, p.mem_percent, p.command))
            conn.commit()
    return {"status": "ok"}

@app.post("/api/cves", dependencies=[Depends(verify_api_key)])
def receive_cves(payload: List[CVEPayload]):
    with get_db() as conn:
        with conn.cursor() as cur:
            host = payload[0].hostname if payload else "azure-vm"
            cur.execute("DELETE FROM cve_details WHERE hostname = %s", (host,))
            for c in payload:
                cur.execute("INSERT INTO cve_details (hostname, cve_id, severity, description) VALUES (%s,%s,%s,%s)", (c.hostname, c.cve_id, c.severity, c.description))
            conn.commit()
    return {"status": "ok"}

@app.post("/api/reports", dependencies=[Depends(verify_api_key)])
def receive_report(payload: ScriptReport):
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO script_reports (hostname, script_name, content) VALUES (%s,%s,%s)", (payload.hostname, payload.script_name, payload.content))
            conn.commit()
    return {"status": "ok"}

@app.post("/api/users", dependencies=[Depends(verify_api_key)])
def receive_users(payload: List[ActiveUserPayload]):
    if not payload: return {"status": "ignored"}
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM active_users WHERE hostname = %s", (payload[0].hostname,))
            for u in payload:
                cur.execute("INSERT INTO active_users (hostname, username, tty, source) VALUES (%s,%s,%s,%s)", (u.hostname, u.username, u.tty, u.source))
            conn.commit()
    return {"status": "ok"}

@app.post("/api/services", dependencies=[Depends(verify_api_key)])
def receive_services(payload: List[ServicePayload]):
    if not payload: return {"status": "ignored"}
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM critical_services WHERE hostname = %s", (payload[0].hostname,))
            for s in payload:
                cur.execute("INSERT INTO critical_services (hostname, service_name, status) VALUES (%s,%s,%s)", (s.hostname, s.service_name, s.status))
            conn.commit()
    return {"status": "ok"}

@app.get("/api/metrics/latest")
def get_latest_metrics(hostname: Optional[str] = None):
    query = "SELECT hostname, cpu_load, memory_usage, critical_cves, high_cves, timestamp FROM host_metrics"
    params = []
    if hostname: query += " WHERE hostname = %s"; params.append(hostname)
    query += " ORDER BY timestamp DESC LIMIT 5"
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute(query, params)
            return [{"hostname": r[0], "cpu": r[1], "mem": r[2], "critical": r[3], "high": r[4], "time": r[5]} for r in cur.fetchall()]

@app.get("/api/disk/latest")
def get_latest_disk(hostname: Optional[str] = None):
    query = "SELECT hostname, disk_total, disk_used, disk_free, disk_io_read, disk_io_write, timestamp FROM disk_metrics"
    params = []
    if hostname: query += " WHERE hostname = %s"; params.append(hostname)
    query += " ORDER BY timestamp DESC LIMIT 1"
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute(query, params)
            r = cur.fetchone()
            return {"hostname": r[0], "total": r[1], "used": r[2], "free": r[3], "io_read": r[4], "io_write": r[5], "time": r[6]} if r else {}

@app.get("/api/processes/latest")
def get_latest_processes(hostname: Optional[str] = None, search: Optional[str] = None):
    query = "SELECT pid, user_name, cpu_percent, mem_percent, command FROM top_processes WHERE 1=1"
    params = []
    if hostname: query += " AND hostname = %s"; params.append(hostname)
    if search: query += " AND command ILIKE %s"; params.append(f"%{search}%")
    query += " ORDER BY timestamp DESC LIMIT 5"
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute(query, params)
            return [{"pid": r[0], "user": r[1], "cpu": r[2], "mem": r[3], "command": r[4]} for r in cur.fetchall()]

@app.get("/api/cves/latest")
def get_latest_cves(hostname: Optional[str] = None, severity: Optional[str] = None, search: Optional[str] = None, limit: int = 50, offset: int = 0):
    query = "SELECT cve_id, severity, description FROM cve_details WHERE 1=1"
    count_query = "SELECT COUNT(*) FROM cve_details WHERE 1=1"
    params = []
    count_params = []
    if hostname:
        query += " AND hostname = %s"; count_query += " AND hostname = %s"; params.append(hostname); count_params.append(hostname)
    if severity and severity != "ALL":
        query += " AND severity = %s"; count_query += " AND severity = %s"; params.append(severity); count_params.append(severity)
    if search:
        query += " AND (cve_id ILIKE %s OR description ILIKE %s)"; count_query += " AND (cve_id ILIKE %s OR description ILIKE %s)"
        params.extend([f"%{search}%", f"%{search}%"]); count_params.extend([f"%{search}%", f"%{search}%"])
    query += " ORDER BY timestamp DESC LIMIT %s OFFSET %s"
    params.extend([limit, offset])
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute(query, params)
            cves = [{"cve_id": r[0], "severity": r[1], "description": r[2]} for r in cur.fetchall()]
            cur.execute(count_query, count_params)
            total = cur.fetchone()[0]
            return {"cves": cves, "total": total, "limit": limit, "offset": offset}

@app.get("/api/reports/{script_name}")
def get_latest_report(script_name: str, hostname: Optional[str] = None):
    query = "SELECT hostname, content, timestamp FROM script_reports WHERE script_name = %s"
    params = [script_name]
    if hostname: query += " AND hostname = %s"; params.append(hostname)
    query += " ORDER BY timestamp DESC LIMIT 1"
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute(query, params)
            r = cur.fetchone()
            return {"hostname": r[0], "content": r[1], "time": r[2]} if r else {"error": "Not found"}

@app.get("/api/users/latest")
def get_latest_users(hostname: Optional[str] = None):
    query = "SELECT username, tty, source, timestamp FROM active_users"
    params = []
    if hostname: query += " WHERE hostname = %s"; params.append(hostname)
    query += " ORDER BY timestamp DESC LIMIT 10"
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute(query, params)
            return [{"user": r[0], "tty": r[1], "source": r[2], "time": r[3]} for r in cur.fetchall()]

@app.get("/api/services/latest")
def get_latest_services(hostname: Optional[str] = None):
    query = "SELECT service_name, status, timestamp FROM critical_services"
    params = []
    if hostname: query += " WHERE hostname = %s"; params.append(hostname)
    query += " ORDER BY timestamp DESC LIMIT 10"
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute(query, params)
            return [{"service": r[0], "status": r[1], "time": r[2]} for r in cur.fetchall()]

# Security audit upgrade (additive schema)
from security_audit import router as security_router, init_schema as init_security_schema
init_security_schema()
app.include_router(security_router)
