# Exposure — Stage 1

Zero-external-dependency Python 3.12 HTTP service backed by SQLite (WAL mode, `PRAGMA synchronous=FULL`).

## Build and Run (Docker)

From the `stage-1/` directory:

```sh
docker build -t exposure-stage1 . && docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage1
```

To persist state across container restarts (or stop/start the same container):

```sh
docker build -t exposure-stage1 . && docker run -d --name exposure-stage1 -e PORT=8080 -p 8080:8080 exposure-stage1
```

## Run Locally (without Docker)

Requires Python 3.12+ (standard library only, no network needed):

```sh
PORT=8080 python3 main.py
```

Optional environment variables:
- `PORT`: TCP port to listen on (default: `8080`)
- `DATA_DIR`: directory for `exposure.db` (default: `./data` locally, `/data` in Docker)
