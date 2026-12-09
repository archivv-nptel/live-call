"""Check tracked files and standalone configuration without network access."""

import json
import re
import subprocess
import tomllib
from pathlib import Path

import yaml

root = Path(__file__).resolve().parents[1]
files = (
    subprocess.check_output(["git", "ls-files", "-z"], cwd=root).decode().split("\0")
)
errors = []
pointer = b"version https://git-lfs.github.com/spec/v1"
machine_path = re.compile(rb"(?<![\w:/])/(?:tmp|workspace)/")
for name in filter(None, files):
    path = root / name
    if path.name == ".gitmodules":
        errors.append(f"Submodule configuration {name}")
    if path.is_symlink():
        continue
    content = path.read_bytes()
    if content.startswith(pointer):
        errors.append(f"Unresolved LFS pointer {name}")
    if machine_path.search(content):
        errors.append(f"Machine-specific absolute path {name}")
    try:
        if path.suffix == ".toml":
            tomllib.loads(content.decode())
        elif path.suffix == ".json":
            json.loads(content)
        elif path.suffix in {".yml", ".yaml"}:
            list(yaml.safe_load_all(content))
    except (ValueError, yaml.YAMLError) as exc:
        errors.append(f"Invalid structured file {name}: {exc}")
index = subprocess.check_output(["git", "ls-files", "--stage"], cwd=root, text=True)
if any(line.startswith("160000 ") for line in index.splitlines()):
    errors.append("Gitlinks remain in the index")
compose = yaml.safe_load((root / "docker-compose.local.yml").read_text())
assert set(compose["services"]) == {"redis", "livekit", "sip", "agent"}
livekit = yaml.safe_load((root / "deploy/livekit.yaml").read_text())
sip = yaml.safe_load((root / "deploy/sip-config.yaml").read_text())
assert livekit["keys"][sip["api_key"]] == sip["api_secret"]
assert sip["ws_url"] == "ws://livekit:7880"
assert livekit["redis"] == sip["redis"] == {"address": "redis:6379"}
assert not errors, "\n".join(errors)
print(f"Verified {len(files) - 1} tracked files and four standalone services")
