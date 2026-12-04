"""One-run loopback ServiceNow Table API mock with read-after-write verification."""
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import socket
from threading import Thread
from time import monotonic, sleep
from uuid import NAMESPACE_URL, uuid5

TABLE = "/api/now/table/sn_si_incident"
FIELDS = {"short_description", "description", "correlation_id"}


class TicketStore:
    def __init__(self):
        self.rows = {}

    def post(self, payload):
        if not isinstance(payload, dict) or set(payload) != FIELDS or not all(
                isinstance(v,str) and v.strip() for v in payload.values()):
            return 400, {"error":"Invalid incident fields"}
        key = uuid5(NAMESPACE_URL, payload["correlation_id"]).hex
        incident = {**payload,"sys_id":key}
        prior = self.rows.get(key)
        if prior is not None and prior != incident:
            return 409, {"error":"Conflicting incident for this correlation ID"}
        self.rows[key] = incident
        return (200 if prior else 201), {"result":incident}

    def get(self, key):
        if key in self.rows:
            return 200, {"result":self.rows[key]}
        return 404, {"error":"Incident not found"}


def handler_for(store):
    class TableHandler(BaseHTTPRequestHandler):
        def respond(self, status, payload):
            raw = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            if self.path != TABLE:
                return self.respond(404, {"error":"Unknown table"})
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 1048576:
                    return self.respond(400, {"error":"Invalid request length"})
                payload = json.loads(self.rfile.read(size))
            except (ValueError, UnicodeError):
                return self.respond(400, {"error":"Invalid JSON"})
            self.respond(*store.post(payload))

        def do_GET(self):
            if not self.path.startswith(TABLE+"/"):
                return self.respond(404, {"error":"Unknown table"})
            self.respond(*store.get(self.path[len(TABLE)+1:]))

        def log_message(self, *args):
            pass
    return TableHandler


@contextmanager
def local_table():
    store = TicketStore()
    try:
        import uvicorn
        from fastapi import FastAPI
        from fastapi.responses import JSONResponse
    except ModuleNotFoundError as exc:
        if exc.name not in {"fastapi","uvicorn"}:
            raise
        with HTTPServer(("127.0.0.1",0),handler_for(store)) as server:
            worker = Thread(target=server.serve_forever, kwargs={"poll_interval":0.05}, daemon=True)
            worker.start()
            try:
                yield server.server_port, "stdlib HTTP"
            finally:
                server.shutdown()
                worker.join()
        return

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.post(TABLE)
    def post_ticket(payload: dict):
        status, body = store.post(payload)
        return JSONResponse(body, status_code=status)

    @app.get(TABLE+"/{key}")
    def get_ticket(key: str):
        status, body = store.get(key)
        return JSONResponse(body, status_code=status)

    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port = sock.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(app,log_level="error",lifespan="off",ws="none"))
        worker = Thread(target=server.run,kwargs={"sockets":[sock]},daemon=True)
        worker.start()
        try:
            deadline = monotonic()+8
            while not server.started and worker.is_alive() and monotonic()<deadline:
                sleep(.02)
            if not server.started:
                raise OSError("Local FastAPI service did not start")
            yield port, "FastAPI"
        finally:
            server.should_exit = True
            worker.join(timeout=8)


def deliver_suite(tickets):
    receipts = []
    with local_table() as (port, engine):
        for ticket in tickets:
            conn = HTTPConnection("127.0.0.1",port,timeout=5)
            try:
                conn.request("POST",TABLE,json.dumps(ticket).encode(),{"Content-Type":"application/json"})
                posted = conn.getresponse()
                reply = json.loads(posted.read())
                if posted.status not in (200,201):
                    raise ValueError(f"Local incident POST failed ({posted.status})")
                key = reply["result"]["sys_id"]
                conn.request("GET",TABLE+"/"+key)
                read = conn.getresponse()
                saved = json.loads(read.read())
                if read.status != 200 or saved.get("result") != {**ticket,"sys_id":key}:
                    raise ValueError("Local incident readback differed from the sent ticket")
                receipts.append({"correlation_id":ticket["correlation_id"],"sys_id":key,
                                 "post":posted.status,"readback":read.status,"backend":engine})
            finally:
                conn.close()
    return receipts
