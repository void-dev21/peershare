"""FastAPI lab console. The piece protocol still runs inside Peer."""

import asyncio
import logging
import os
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, File, Form, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .manager import LogBuffer, Manager, WebError, save_upload

log = logging.getLogger("peershare.web")
STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")


def create_app(data_dir):
    manager = Manager(data_dir)
    peershare_log = logging.getLogger("peershare")
    peershare_log.setLevel(logging.INFO)
    for handler in list(peershare_log.handlers):
        if isinstance(handler, LogBuffer):
            peershare_log.removeHandler(handler)
    peershare_log.addHandler(manager.logs)
    sockets = set()

    @asynccontextmanager
    async def lifespan(app):
        pusher = asyncio.create_task(_push_snapshots(app, sockets))
        app.state.pusher = pusher
        try:
            yield
        finally:
            pusher.cancel()
            peershare_log.removeHandler(manager.logs)
            manager.shutdown()

    app = FastAPI(title="PeerShare lab", docs_url=None, redoc_url=None, lifespan=lifespan)
    app.state.manager = manager
    app.state.sockets = sockets

    @app.exception_handler(WebError)
    async def web_error(_request, exc):
        return JSONResponse(status_code=exc.status, content={"error": str(exc)})

    @app.get("/")
    def index():
        return FileResponse(os.path.join(STATIC_DIR, "index.html"))

    @app.get("/api/status")
    def status():
        snap = manager.snapshot()
        return {
            "settings": snap["settings"],
            "tracker": snap["tracker"],
            "relay": snap["relay"],
            "transfers": len(snap["transfers"]),
        }

    @app.get("/api/network")
    def network():
        snap = manager.snapshot()
        return {"peers": snap["network"], "last_test": snap["last_test"]}

    @app.get("/api/peers")
    def peers():
        return {"peers": manager.snapshot()["peers"]}

    @app.get("/api/transfers")
    def transfers():
        return {"transfers": manager.snapshot()["transfers"]}

    @app.get("/api/logs")
    def logs():
        return {"logs": manager.logs.snapshot()}

    @app.post("/api/settings")
    def settings(body: dict):
        return manager.update_settings(body)

    @app.post("/api/tracker/start")
    def tracker_start(body: Optional[dict] = None):
        body = body or {}
        return manager.start_tracker(port=int(body.get("port") or 0), host=body.get("host") or "0.0.0.0")

    @app.post("/api/tracker/stop")
    def tracker_stop():
        return manager.stop_tracker()

    @app.post("/api/relay/start")
    def relay_start(body: Optional[dict] = None):
        body = body or {}
        return manager.start_relay(port=int(body.get("port") or 0), host=body.get("host") or "0.0.0.0")

    @app.post("/api/relay/stop")
    def relay_stop():
        return manager.stop_relay()

    @app.post("/api/files/share")
    def share(file: UploadFile = File(...)):
        _name, path = save_upload(file, os.path.join(manager.data_dir, "shares"))
        return manager.share_file(file.filename, path)

    @app.post("/api/files/download")
    def download(meta: UploadFile = File(...), destination: str = Form(...)):
        _name, path = save_upload(meta, os.path.join(manager.data_dir, "meta"))
        try:
            return manager.start_download(path, destination)
        except WebError:
            raise

    @app.post("/api/transfers/{transfer_id}/stop")
    def stop(transfer_id: str):
        return manager.stop_transfer(transfer_id)

    @app.get("/api/transfers/{transfer_id}/file")
    def download_file(transfer_id: str):
        transfer = manager.get_transfer(transfer_id)
        if not os.path.isfile(transfer.file_path):
            raise WebError("file is not on disk", 404)
        return FileResponse(transfer.file_path, filename=os.path.basename(transfer.file_path))

    @app.get("/api/transfers/{transfer_id}/meta")
    def download_meta(transfer_id: str):
        transfer = manager.get_transfer(transfer_id)
        if not os.path.isfile(transfer.meta_path):
            raise WebError("metadata is not on disk", 404)
        return FileResponse(transfer.meta_path, filename=os.path.basename(transfer.peer.meta.name) + ".meta.json")

    @app.post("/api/network/test")
    def network_test():
        return manager.run_connection_test()

    @app.websocket("/ws")
    async def ws(socket: WebSocket):
        await socket.accept()
        app.state.sockets.add(socket)
        try:
            await socket.send_json(manager.snapshot())
            while True:
                await socket.receive_text()
        except WebSocketDisconnect:
            pass
        finally:
            app.state.sockets.discard(socket)

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    return app


async def _push_snapshots(app, sockets):
    try:
        while True:
            payload = app.state.manager.snapshot()
            dead = []
            for socket in list(sockets):
                try:
                    await socket.send_json(payload)
                except Exception:
                    dead.append(socket)
            for socket in dead:
                sockets.discard(socket)
            await asyncio.sleep(0.5)
    except asyncio.CancelledError:
        return


def main(argv=None):
    import argparse
    import uvicorn

    parser = argparse.ArgumentParser(prog="peershare web")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--data-dir", default="peershare-ui-data")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S")
    app = create_app(os.path.abspath(args.data_dir))
    print(f"PeerShare UI at http://{args.host}:{args.port}/")
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0
