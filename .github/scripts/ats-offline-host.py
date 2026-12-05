"""Run only the pinned native-tool inventory in a disconnected container."""

import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import uuid

REPOSITORY = "repocache-project/repocache"
REPOSITORY_ID = "1425889415"
WORKFLOW = ".github/workflows/ats-offline-qualification.yml"
NATIVE = ".github/scripts/ats-offline-native.py"
MANIFEST = "sha256:44c96fc796bf37fc3e5532af167b046cac3b966461e49ec4425503ad1f792204"
CONFIG = "sha256:a268dfec3b2547e48aa52855187408a22b5977581b517c4a456e50c24a960811"
IMAGE = "docker.io/almalinux/10-toolbox@" + MANIFEST
DIGESTS = {IMAGE, "almalinux/10-toolbox@" + MANIFEST}
SOCKET = "/var/run/docker.sock"
MIB = 1024**2
TMPFS = {
    path: f"rw,noexec,nosuid,nodev,size={size}m,mode=0700,uid=65534,gid=65534"
    for path, size in (("/scratch", 256), ("/var/tmp", 32), ("/tmp", 32))
}
SECURITY = "no-new-privileges"
MEMORY = 512 * MIB
TASK_LABEL = "org.repocache.qualification"
OWNER_LABEL = TASK_LABEL + ".owner"
NO_IMAGE = {f"Error response from daemon: No such image: {ref}" for ref in DIGESTS}


class Blocked(RuntimeError):
    """Sanitized failure reported as a stage, field and value."""


def require(condition, stage, field, value="missing-or-mismatch"):
    if not condition:
        raise Blocked(f"stage={stage} field={field} value={value}")


def run(stage, argv, seconds=12, *, data=None, check=True):
    try:
        result = subprocess.run(argv, input=data, stdin=subprocess.DEVNULL if data is None else None,
                                capture_output=True, timeout=seconds)
    except subprocess.TimeoutExpired as exc:
        raise Blocked(f"stage={stage} field=timeout_seconds value={seconds}") from exc
    except OSError as exc:
        raise Blocked(f"stage={stage} field=exec_errno value={exc.errno}") from exc
    if check:
        require(result.returncode == 0, stage, "exit", result.returncode)
    return result


def docker(stage, *args, **kwargs):
    return run(stage, ["docker", "--host=unix://" + SOCKET, *args], **kwargs)


def json_output(stage, output):
    try:
        return json.loads(output)
    except (ValueError, UnicodeError) as exc:
        raise Blocked(f"stage={stage} field=json value=invalid") from exc


def guard(env, event):
    expected = {
        "GITHUB_REPOSITORY": REPOSITORY, "GITHUB_REPOSITORY_ID": REPOSITORY_ID,
        "GITHUB_REF": "refs/heads/main", "GITHUB_REF_PROTECTED": "true",
        "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_SERVER_URL": "https://github.com",
        "GITHUB_WORKFLOW_REF": f"{REPOSITORY}/{WORKFLOW}@refs/heads/main",
        "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64",
    }
    for field, value in expected.items():
        require(env.get(field) == value, "event", field)
    sha = env.get("GITHUB_SHA", "")
    require(re.fullmatch(r"[a-f0-9]{40}", sha) and env.get("GITHUB_WORKFLOW_SHA") == sha,
            "event", "workflow_sha")
    require(re.fullmatch(r"[0-9]{1,20}", env.get("GITHUB_RUN_ID", "")), "event", "run_id")
    repo = event.get("repository") or {}
    require(repo.get("id") == int(REPOSITORY_ID) and repo.get("full_name") == REPOSITORY
            and repo.get("private") is False and not event.get("inputs"), "event", "payload")
    return sha


def preflight():
    env = os.environ
    event = json_output("event", Path(env["GITHUB_EVENT_PATH"]).read_bytes())
    sha = guard(env, event)
    release = Path("/etc/os-release").read_text().splitlines()
    require(os.uname().machine == "x86_64" and {"ID=ubuntu", 'VERSION_ID="24.04"'} <= set(release),
            "runner", "ubuntu-24.04-x86_64")
    root = Path.cwd()
    require(root == Path(env["GITHUB_WORKSPACE"]).resolve(), "checkout", "workspace")
    for tool in ("git", "docker"):
        require(shutil.which(tool), "host-tools", tool)
    git = lambda *args: run("checkout", ["git", *args]).stdout
    require(git("rev-parse", "--show-toplevel").decode().strip() == str(root)
            and git("rev-parse", "HEAD").decode().strip() == sha
            and git("status", "--porcelain", "--untracked-files=all") == b"", "checkout", "identity")
    for path in (WORKFLOW, NATIVE, ".github/scripts/ats-offline-host.py"):
        require(Path(path).is_file() and not Path(path).is_symlink()
                and git("show", f"{sha}:{path}") == Path(path).read_bytes(), "checkout", path)
    for field in ("http_proxy", "https_proxy", "all_proxy", "no_proxy", "docker_host",
                  "docker_context", "docker_tls", "docker_tls_verify", "docker_cert_path",
                  "docker_config", "docker_default_platform", "docker_api_version"):
        require(not env.get(field) and not env.get(field.upper()), "host-config", field)
    client = Path.home() / ".docker/config.json"
    if client.exists():
        config = json_output("host-config", client.read_bytes())
        require(not any(config.get(k) for k in ("proxies", "currentContext", "auths", "credsStore", "credHelpers")),
                "host-config", "docker_client_overrides")
    require(stat.S_ISSOCK(Path(SOCKET).stat().st_mode), "daemon", "local_unix_socket")
    info = json_output("daemon", docker("daemon", "info", "--format", "{{json .}}").stdout)
    registry = info.get("RegistryConfig") or {}
    require(info.get("OSType") == "linux" and info.get("Architecture") == "x86_64"
            and info.get("DefaultRuntime") == "runc" and info.get("CgroupVersion") == "2",
            "daemon", "platform_runtime_cgroup")
    options = info.get("SecurityOptions") or []
    require("name=seccomp,profile=builtin" in options, "daemon", "builtin_seccomp")
    require(not any(info.get(k) for k in ("HTTPProxy", "HTTPSProxy", "NoProxy"))
            and not registry.get("Mirrors")
            and set(registry.get("InsecureRegistryCIDRs") or []) <= {"127.0.0.0/8", "::1/128"}
            and all(value.get("Secure") is True
                    for name, value in (registry.get("IndexConfigs") or {}).items() if name != "localhost"),
            "daemon", "registry_policy")
    require(registry.get("IndexConfigs", {}).get("docker.io", {}).get("Secure") is True,
            "daemon", "docker_io_tls")
    print(f"host=pass sha={sha} daemon_rootless={'name=rootless' in options}", flush=True)
    return Path(NATIVE).read_bytes()


def inspect_image():
    result = docker("image-inspect", "image", "inspect", IMAGE, check=False)
    if result.returncode:
        require(result.returncode == 1 and result.stdout.strip() in (b"", b"[]")
                and result.stderr.decode(errors="replace").strip() in NO_IMAGE,
                "image-inspect", "unexpected_exit", result.returncode)
        return None
    entries = json_output("image-inspect", result.stdout)
    require(isinstance(entries, list) and len(entries) == 1, "image-inspect", "entry_count")
    image = entries[0]
    require(image.get("Id") == CONFIG and image.get("Os") == "linux"
            and image.get("Architecture") == "amd64" and not image.get("Variant")
            and DIGESTS.intersection(image.get("RepoDigests") or []), "image-inspect", "identity")
    require(not image["Config"].get("Volumes"), "image-inspect", "image_volumes")
    return image


def create_args(name, owner):
    args = [
        "create", "--name", name, "--label=" + TASK_LABEL + "=" + name,
        "--label=" + OWNER_LABEL + "=" + owner, "--pull=never", "--platform=linux/amd64",
        "--network=none", "--ipc=none", "--cgroupns=private",
        "--user=65534:65534", "--read-only", "--cap-drop=ALL", "--security-opt=" + SECURITY,
        "--pids-limit=64", "--memory=512m", "--memory-swap=512m", "--cpus=1",
        "--log-driver=none", "--no-healthcheck", "--entrypoint=/usr/bin/python3", "-i",
    ]
    for path, options in TMPFS.items():
        args.extend(("--tmpfs", f"{path}:{options}"))
    return [*args, IMAGE, "-I", "-S", "-"]


def check_container(container, image, ident):
    host, conf = container["HostConfig"], container["Config"]
    expected = {
        "NetworkMode": "none", "IpcMode": "none", "CgroupnsMode": "private",
        "ReadonlyRootfs": True, "Privileged": False, "CapDrop": ["ALL"],
        "PidsLimit": 64, "Memory": MEMORY, "MemorySwap": MEMORY, "NanoCpus": 10**9,
        "Tmpfs": TMPFS, "PidMode": "", "UTSMode": "",
    }
    for field, value in expected.items():
        require(host.get(field) == value, "container-inspect", field)
    require(host.get("SecurityOpt") in ([SECURITY], [SECURITY + ":true"])
            and host.get("LogConfig", {}).get("Type") == "none", "container-inspect", "security_log")
    for field in ("Binds", "Mounts", "VolumesFrom", "Devices", "DeviceRequests",
                  "CapAdd", "PortBindings", "GroupAdd"):
        require(not host.get(field), "container-inspect", field)
    require(container.get("Id") == ident and container.get("Image") == CONFIG
            and conf.get("User") == "65534:65534" and conf.get("Entrypoint") == ["/usr/bin/python3"]
            and conf.get("Cmd") == ["-I", "-S", "-"] and conf.get("OpenStdin") is True
            and conf.get("Healthcheck", {}).get("Test") == ["NONE"], "container-inspect", "entrypoint_identity")
    require(set(conf.get("Env") or []) <= set(image["Config"].get("Env") or []),
            "container-inspect", "environment_projection")
    require(not any(m.get("Type") != "tmpfs" or m.get("Destination") not in TMPFS
                    for m in container.get("Mounts", [])), "container-inspect", "mounts")


def container_matches(name):
    """Query both selectors independently so a collision on either blocks creation."""
    matches = []
    for selector in (f"name=^/?{name}$", f"label={TASK_LABEL}={name}"):
        ids = docker("container-ownership", "container", "ls", "--all", "--no-trunc",
                     "--filter", selector, "--format", "{{.ID}}").stdout.decode().split()
        require(len(ids) <= 1 and all(re.fullmatch(r"[a-f0-9]{64}", item) for item in ids),
                "container-ownership", "unique_full_id")
        matches.append(ids)
    return matches


def owned_container(ident, name, owner):
    records = json_output("container-inspect", docker("container-inspect", "container", "inspect", ident).stdout)
    require(isinstance(records, list) and len(records) == 1, "container-inspect", "entry_count")
    container = records[0]
    labels = container.get("Config", {}).get("Labels") or {}
    require(container.get("Id") == ident and container.get("Name") == "/" + name
            and labels.get(TASK_LABEL) == name and labels.get(OWNER_LABEL) == owner,
            "container-ownership", "id_name_and_labels")
    return container


def cleanup_container(name, owner, ident):
    by_name, by_label = container_matches(name)
    if not by_name and not by_label and ident is None:
        return
    require(by_name == by_label and len(by_name) == 1 and (ident is None or by_name[0] == ident),
            "cleanup-container", "matching_name_label_and_id")
    owned_container(by_name[0], name, owner)
    docker("cleanup-container", "rm", "-f", by_name[0])


def qualify(data):
    name = "ats-offline-qualification-" + os.environ["GITHUB_RUN_ID"]
    owner = uuid.uuid4().hex
    require(container_matches(name) == [[], []], "container-ownership", "preexisting_name_or_label")
    image = inspect_image()
    added_reference = image is None
    ident = None
    create_attempted = False
    try:
        if added_reference:
            docker("image-pull", "pull", "--platform=linux/amd64", IMAGE, seconds=240)
            image = inspect_image()
            require(image is not None, "image-inspect", "pinned_image_after_pull")
        print(f"image=pass manifest={MANIFEST} config={CONFIG} platform=linux/amd64", flush=True)
        require(container_matches(name) == [[], []], "container-ownership", "preexisting_name_or_label")
        create_attempted = True
        candidate = docker("container-create", *create_args(name, owner)).stdout.decode().strip()
        require(re.fullmatch(r"[a-f0-9]{64}", candidate), "container-create", "container_id")
        ident = candidate
        check_container(owned_container(ident, name, owner), image, ident)
        result = docker("offline-inventory", "start", "-ai", ident, seconds=120, data=data, check=False)
        sys.stdout.buffer.write(result.stdout)
        sys.stdout.flush()
        require(result.returncode == 0, "offline-inventory", "exit", result.returncode)
        require(b"native-qualification=pass\n" in result.stdout.splitlines(keepends=True),
                "offline-inventory", "completion_record")
    finally:
        primary_failure = sys.exc_info()[0] is not None
        failures = []
        if create_attempted:
            try:
                cleanup_container(name, owner, ident)
            except (Blocked, KeyError, OSError, TypeError, ValueError) as exc:
                failures.append(str(exc) if isinstance(exc, Blocked) else
                                f"stage=cleanup-container field=unexpected_input value={type(exc).__name__}")
        if added_reference:
            try:
                if inspect_image() is not None:
                    docker("cleanup-image", "image", "rm", IMAGE)
            except (Blocked, KeyError, OSError, TypeError, ValueError) as exc:
                failures.append(str(exc) if isinstance(exc, Blocked) else
                                f"stage=cleanup-image field=unexpected_input value={type(exc).__name__}")
        for failure in failures:
            print(failure, flush=True)
        if failures and not primary_failure:
            raise Blocked("stage=cleanup field=resource_removal value=failed")
    print("cleanup=pass qualification=pass", flush=True)


if __name__ == "__main__":
    try:
        qualify(preflight())
    except Blocked as exc:
        print(f"qualification=blocked {exc}", flush=True)
        sys.exit(1)
    except (KeyError, OSError, TypeError, ValueError) as exc:
        print(f"qualification=blocked stage=preflight-or-inspection field=unexpected_input value={type(exc).__name__}",
              flush=True)
        sys.exit(1)
