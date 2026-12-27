from __future__ import annotations

import hashlib
import json
import os
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PUBLIC_DIR = ROOT / "apps" / "playground" / "public"
ENV_PATH = ROOT.parent / ".env"
PROJECT_NAME = "idemseal-playground"


def load_token() -> str:
    if os.environ.get("VERCEL_TOKEN"):
        return os.environ["VERCEL_TOKEN"].strip()
    if ENV_PATH.exists():
        for line in ENV_PATH.read_text().splitlines():
            line = line.strip()
            if line.startswith("VERCEL_TOKEN="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    raise RuntimeError("VERCEL_TOKEN not found in environment or parent .env")


def api_request(method: str, path: str, token: str, payload: dict | bytes | None = None, content_type: str = "application/json") -> dict:
    url = f"https://api.vercel.com{path}"
    data = None
    headers = {"Authorization": f"Bearer {token}"}
    if payload is not None:
        if isinstance(payload, bytes):
            data = payload
            headers["Content-Type"] = content_type
        else:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Vercel API {method} {path} failed ({e.code}): {body}") from e


def upload_file(content: bytes, token: str) -> str:
    sha = hashlib.sha1(content).hexdigest()
    req = urllib.request.Request(
        "https://api.vercel.com/v2/files",
        data=content,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/octet-stream",
            "x-vercel-digest": sha,
            "Content-Length": str(len(content)),
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            resp.read()
    except urllib.error.HTTPError as e:
        if e.code != 409:
            raise RuntimeError(f"File upload failed ({e.code}): {e.read().decode('utf-8', errors='replace')}") from e
    return sha


def main() -> None:
    token = load_token()
    for asset in ("index.html", "styles.css", "main.js", "main.css"):
        if not (PUBLIC_DIR / asset).is_file():
            raise RuntimeError(f"Missing {asset}. Run bun run build:playground first.")

    files_manifest = []
    for path in sorted(PUBLIC_DIR.rglob("*")):
        if path.is_file():
            rel = path.relative_to(PUBLIC_DIR).as_posix()
            raw = path.read_bytes()
            sha = upload_file(raw, token)
            files_manifest.append({"file": rel, "sha": sha, "size": len(raw)})

    vercel_json = ROOT / "vercel.json"
    if vercel_json.exists():
        # This uploader sends prebuilt files at the deployment root. The build
        # command and output directory apply only to repository deployments.
        config = json.loads(vercel_json.read_text(encoding="utf-8"))
        raw = json.dumps({"headers": config["headers"]}).encode("utf-8")
        sha = upload_file(raw, token)
        files_manifest.append({"file": "vercel.json", "sha": sha, "size": len(raw)})

    dep = api_request(
        "POST",
        "/v13/deployments",
        token,
        {
            "name": PROJECT_NAME,
            "files": files_manifest,
            "target": "production",
            "projectSettings": {"framework": None},
        },
    )
    project_id = dep.get("projectId") or PROJECT_NAME
    # Disable Vercel SSO Protection so playground is publicly accessible (HTTP 200)
    api_request("PATCH", f"/v9/projects/{project_id}", token, {"ssoProtection": None})
    alias = dep.get("alias", [])
    print(f"Deployed {PROJECT_NAME}: https://{dep.get('url')}")
    if alias:
        print(f"Production alias: https://{alias[0]}")


if __name__ == "__main__":
    main()
