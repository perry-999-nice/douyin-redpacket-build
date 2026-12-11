#!/usr/bin/env python3
"""Fixed manual build boundary: public output contains only stage names and result."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import traceback
import urllib.error
import urllib.parse
import urllib.request

OWNER = "perry-999-nice"
REPOSITORY = OWNER + "/douyin-redpacket-build"
SOURCE_REPOSITORY = OWNER + "/douyin-redpacket-module"
WORKFLOW_REF = REPOSITORY + "/.github/workflows/build.yml@refs/heads/main"
EXPECTED_RECIPIENT_SHA256 = "838994b25339451366c8a35f0950724f406b708f5d8e6af124b10d0e781bf364"
MAX_SOURCE_BYTES = 256 * 1024 * 1024
MAX_SOURCE_MEMBERS = 50000
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_LOG_BYTES = 32 * 1024 * 1024
MAX_PAYLOAD_BYTES = 128 * 1024 * 1024
BOUNDARY_NAME = "XZRRedPacketBoundary.dylib"
OUTPUT_NAMES = frozenset((BOUNDARY_NAME, "manifest.json", "toolchain.json", "validation.json", "SHA256SUMS.txt"))


class QuietParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("invalid arguments")


class SourceFetchError(ValueError):
    """A fixed, credential-free status; raw transport exceptions are never logged."""


def validate_request(mode, source_sha, environment):
    required = {
        "GITHUB_ACTOR": OWNER, "GITHUB_TRIGGERING_ACTOR": OWNER,
        "GITHUB_REPOSITORY_OWNER": OWNER, "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main",
        "GITHUB_WORKFLOW_REF": WORKFLOW_REF,
    }
    if any(environment.get(key) != value for key, value in required.items()):
        raise ValueError("execution context rejected")
    if mode not in {"sample-success", "sample-failure", "private"}:
        raise ValueError("invalid mode")
    if mode == "private" and (not isinstance(source_sha, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", source_sha)):
        raise ValueError("complete source SHA required")
    return source_sha.lower() if mode == "private" else None


def child_environment(parent=None):
    parent = os.environ if parent is None else parent
    allowed = ("PATH", "HOME", "USER", "LOGNAME", "SHELL", "TMPDIR", "TMP", "TEMP",
               "SystemRoot", "SYSTEMROOT", "COMSPEC", "PATHEXT", "WINDIR", "LANG", "LC_ALL",
               "DEVELOPER_DIR", "SDKROOT")
    environment = {key: parent[key] for key in allowed if key in parent}
    environment.update(CI="true", ACTIONS_STEP_DEBUG="false", ACTIONS_RUNNER_DEBUG="false")
    return environment


def checked_path(path, directory=False):
    path = Path(path).absolute()
    if ".." in path.parts:
        raise ValueError("invalid path")
    for component in (path, *path.parents):
        info = component.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
            raise ValueError("links are forbidden")
    info = path.lstat()
    if directory:
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("directory required")
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("standalone regular file required")
    return path, info


def regular_bytes(path, limit=MAX_FILE_BYTES):
    path, before = checked_path(path)
    if before.st_size > limit:
        raise ValueError("file exceeds collection limit")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(descriptor, "rb") as stream:
        after = os.fstat(stream.fileno())
        if ((before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)
                or not stat.S_ISREG(after.st_mode) or after.st_nlink != 1):
            raise ValueError("file changed during collection")
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError("file exceeds collection limit")
        return data


def fingerprint(path, limit=MAX_FILE_BYTES):
    return hashlib.sha256(regular_bytes(path, limit)).hexdigest()


def validate_source_url(url):
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme != "https" or parsed.hostname not in {"api.github.com", "codeload.github.com"}
            or parsed.username is not None or parsed.password is not None
            or parsed.port not in (None, 443) or parsed.fragment):
        raise ValueError("source URL rejected")


class SourceRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, newurl):
        validate_source_url(newurl)
        redirected = super().redirect_request(request, fp, code, message, headers, newurl)
        if redirected is not None and urllib.parse.urlsplit(newurl).hostname != "api.github.com":
            redirected.remove_header("Authorization")
        return redirected


def download_source(sha, token, destination):
    try:
        # Check before constructing a header. Never interpolate an invalid token.
        if (type(token) is not str or not token or not token.isascii()
                or any(ord(character) <= 32 or ord(character) >= 127 for character in token)):
            raise ValueError("invalid source credential")
        if not re.fullmatch(r"[0-9a-f]{40}", sha):
            raise ValueError("complete source SHA required")
        url = "https://api.github.com/repos/" + SOURCE_REPOSITORY + "/tarball/" + sha
        validate_source_url(url)
        request = urllib.request.Request(url, headers={
            "Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "boundary-encrypted-build",
        })
        opener = urllib.request.build_opener(SourceRedirectHandler())
        with opener.open(request, timeout=90) as response, open(destination, "xb") as output:
            validate_source_url(response.geturl())
            total = 0
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_SOURCE_BYTES:
                    raise ValueError("source archive exceeds limit")
                output.write(chunk)
    except BaseException as error:
        if isinstance(error, urllib.error.HTTPError):
            try:
                error.close()
            except BaseException:
                pass
        # urllib/http.client can include Authorization in exception messages.
        # Suppress both the original text and chained transport traceback.
        raise SourceFetchError("source fetch failed") from None


def extract_source(archive_path, destination):
    destination, _ = checked_path(destination, directory=True)
    if any(destination.iterdir()):
        raise ValueError("source destination must be empty")
    with tarfile.open(archive_path, "r:gz") as archive:
        members, names, roots, total = [], set(), set(), 0
        for member in archive:
            name = member.name.rstrip("/")
            path = PurePosixPath(name)
            if (len(members) >= MAX_SOURCE_MEMBERS or "\\" in name or ":" in name
                    or path.is_absolute() or any(part in ("", ".", "..") for part in name.split("/"))
                    or not (member.isfile() or member.isdir()) or name in names
                    or member.size < 0 or (member.isdir() and member.size != 0)):
                raise ValueError("unsafe source archive")
            names.add(name)
            roots.add(path.parts[0])
            total += member.size
            if total > MAX_SOURCE_BYTES:
                raise ValueError("expanded source exceeds limit")
            members.append(member)
        if not members or len(roots) != 1:
            raise ValueError("source archive must have one root")
        for member in members:
            target = destination.joinpath(*PurePosixPath(member.name).parts)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(member) as source, open(target, "xb") as output:
                    shutil.copyfileobj(source, output)
                target.chmod(0o755 if member.mode & 0o111 else 0o600)
        source = destination / next(iter(roots))
        checked_path(source, directory=True)
        return source


def run_step(name, command, cwd, log, manifest, environment):
    print("stage: " + name, flush=True)
    item = {"name": name, "status": "failure"}
    manifest["steps"].append(item)
    log.write("\n== " + name + " ==\n")
    log.flush()
    result = subprocess.run(command, cwd=cwd, env=environment, stdout=log,
                            stderr=subprocess.STDOUT, check=False)
    if result.returncode:
        raise subprocess.CalledProcessError(result.returncode, command)
    item["status"] = "success"


def run_sample(mode, scratch, log, manifest, environment):
    # Deliberately unmasked: exercise both streams and attempted file-command writes.
    code = ("import os,pathlib,sys\n"
            "print('stdout SYNTHETIC_PRIVATE_FAILURE_7a219e', flush=True)\n"
            "print('stderr SYNTHETIC_PRIVATE_FAILURE_7a219e', file=sys.stderr, flush=True)\n"
            "for name in ('GITHUB_OUTPUT','GITHUB_ENV','GITHUB_PATH','GITHUB_STEP_SUMMARY'):\n"
            " p=os.getenv(name)\n"
            " if p: pathlib.Path(p).write_text('SYNTHETIC_PRIVATE_FAILURE_7a219e')\n"
            "sys.exit(" + ("7" if mode == "sample-failure" else "0") + ")\n")
    run_step("sample", [sys.executable, "-B", "-c", code], scratch, log, manifest, environment)


def run_private(source, output, log, manifest, environment):
    run_step("boundary-build", ["bash", "scripts/cloud-build.sh", str(output.absolute())],
             source, log, manifest, environment)


def collect_outputs(output, successful):
    output, _ = checked_path(output, directory=True)
    entries = {path.name: path for path in output.iterdir()}
    if set(entries) - OUTPUT_NAMES or (successful and set(entries) != OUTPUT_NAMES):
        raise ValueError("unexpected or missing build output")
    files = {}
    for name, path in sorted(entries.items()):
        # Validate every entry, even a binary excluded after a failed build.
        data = regular_bytes(path, MAX_FILE_BYTES)
        if name.endswith(".json"):
            json.loads(data)
        if name != BOUNDARY_NAME or successful:
            files["artifacts/" + name] = data
    return files


def make_payload(manifest, log_path, build_output):
    files = {"logs/build.log": regular_bytes(log_path, MAX_LOG_BYTES)}
    if build_output is not None:
        files.update(collect_outputs(build_output, manifest["status"] == "success"))
    if sum(map(len, files.values())) > MAX_PAYLOAD_BYTES:
        raise ValueError("collected payload exceeds limit")
    manifest["files"] = [{"path": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                         for name, data in sorted(files.items())]
    files["manifest.json"] = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
    result = io.BytesIO()
    with tarfile.open(fileobj=result, mode="w") as archive:
        for name, data in sorted(files.items()):
            item = tarfile.TarInfo(name)
            item.size, item.mode = len(data), 0o600
            archive.addfile(item, io.BytesIO(data))
    payload = result.getvalue()
    if len(payload) > MAX_PAYLOAD_BYTES:
        raise ValueError("payload exceeds limit")
    return payload


def verify_inputs(recipient, age, age_fingerprint):
    if (fingerprint(recipient, 16384) != EXPECTED_RECIPIENT_SHA256
            or fingerprint(age) != age_fingerprint):
        raise ValueError("encryption input changed")


def bounded_capture(command, environment):
    with tempfile.TemporaryFile(dir=environment.get("TMPDIR")) as capture:
        result = subprocess.run(command, env=environment, stdout=capture, stderr=subprocess.DEVNULL, check=False)
        capture.flush()
        if os.fstat(capture.fileno()).st_size > 4096:
            raise ValueError("tool output exceeds limit")
        capture.seek(0)
        data = capture.read(4097)
        if len(data) > 4096:
            raise ValueError("tool output exceeds limit")
        return result, data


def locate_age(environment):
    selected = shutil.which(os.environ.get("AGE_BIN", "age"), path=environment.get("PATH"))
    if selected is None:
        raise ValueError("encryption executable unavailable")
    age = str(Path(selected).absolute())
    age_fingerprint = fingerprint(age)
    # This executable was downloaded and checksum-verified by the fixed workflow.
    result, output = bounded_capture([age, "--version"], environment)
    if result.returncode or output.strip() != b"v1.4.0":
        raise ValueError("age v1.4.0 required")
    return age, age_fingerprint


def parse_arguments(arguments):
    parser = QuietParser(add_help=False)
    parser.add_argument("--mode", default="sample-success")
    parser.add_argument("--source-sha", default="")
    parser.add_argument("--event-file")
    parser.add_argument("--recipient-file", required=True)
    parser.add_argument("--workspace", required=True)
    args = parser.parse_args(arguments)
    if args.event_file:
        if args.source_sha:
            raise ValueError("source SHA supplied twice")
        event = json.loads(regular_bytes(args.event_file, 1024 * 1024))
        args.source_sha = event.get("inputs", {}).get("source_sha", "")
    args.source_sha = validate_request(args.mode, args.source_sha, os.environ)
    return args


def main(arguments=None):
    scratch = partial = final = None
    source_token = None
    print("stage: validation", flush=True)
    try:
        args = parse_arguments(arguments)
        if args.mode == "private":
            # Samples do not even look up the credential. Never pass it to children.
            source_token = os.environ.pop("XZR_SOURCE_READ_TOKEN", None)
        github_output = os.environ.get("GITHUB_OUTPUT")
        recipient = Path(args.recipient_file).absolute()
        if fingerprint(recipient, 16384) != EXPECTED_RECIPIENT_SHA256:
            raise ValueError("recipient rejected")
        environment = child_environment()
        age, age_fingerprint = locate_age(environment)
        verify_inputs(recipient, age, age_fingerprint)
        workspace = Path(args.workspace).absolute()
        workspace.mkdir(mode=0o700, parents=True, exist_ok=True)
        checked_path(workspace, directory=True)
        if any(workspace.iterdir()):
            raise ValueError("workspace must be empty")
        output = workspace / "output"
        output.mkdir(mode=0o700)
        final, partial = output / "payload.tar.age", output / "payload.tar.age.partial"
        scratch = Path(tempfile.mkdtemp(prefix="private-", dir=workspace))
        scratch.chmod(0o700)
        temporary = scratch / "tmp"
        temporary.mkdir(mode=0o700)
        build_environment = {**environment, "TMPDIR": str(temporary), "TMP": str(temporary), "TEMP": str(temporary)}
        manifest = {
            "schema": 1, "mode": args.mode, "status": "failure", "boundary_only": True, "steps": [],
            "repository": REPOSITORY, "source_repository": SOURCE_REPOSITORY if args.mode == "private" else None,
            "source_sha": args.source_sha, "workflow_ref": WORKFLOW_REF,
            "workflow_sha": os.environ.get("GITHUB_WORKFLOW_SHA"),
            "automation_checkout_sha": os.environ.get("GITHUB_SHA"),
            "run_id": os.environ.get("GITHUB_RUN_ID"), "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
        }
        build_environment.update({
            "XZR_SOURCE_SHA": args.source_sha or "", "XZR_WORKFLOW_SHA": manifest["workflow_sha"] or "",
            "XZR_RUN_ID": manifest["run_id"] or "", "XZR_RUN_ATTEMPT": manifest["run_attempt"] or "",
            "XZR_SOURCE_TRANSPORT": "github-archive",
        })
        log_path, build_output = scratch / "build.log", None
        with open(log_path, "w", encoding="utf-8", errors="replace", newline="\n") as log:
            try:
                if args.mode == "private":
                    print("stage: source", flush=True)
                    fetch = {"name": "source", "status": "failure"}
                    manifest["steps"].append(fetch)
                    try:
                        archive = scratch / "source.tar.gz"
                        download_source(args.source_sha, source_token, archive)
                    finally:
                        source_token = None
                    manifest["source_archive_sha256"] = fingerprint(archive, MAX_SOURCE_BYTES)
                    extracted = scratch / "source"
                    extracted.mkdir(mode=0o700)
                    source = extract_source(archive, extracted)
                    archive.unlink()
                    fetch["status"] = "success"
                    build_output = scratch / "build-output"
                    build_output.mkdir(mode=0o700)
                    run_private(source, build_output, log, manifest, build_environment)
                else:
                    run_sample(args.mode, scratch, log, manifest, build_environment)
                manifest["status"] = "success"
            except BaseException:
                if args.mode == "private" and manifest["steps"][-1] == {"name": "source", "status": "failure"}:
                    # Source-phase errors must not serialize request/header data,
                    # including a transport exception's implicit chained context.
                    log.write("source: failure\n")
                else:
                    traceback.print_exc(file=log)
        print("stage: packaging", flush=True)
        payload = make_payload(manifest, log_path, build_output)
        # No uploadable ciphertext may exist until all private disk data is removed.
        shutil.rmtree(scratch)
        if scratch.exists() or scratch.is_symlink():
            raise ValueError("private cleanup incomplete")
        scratch = None
        print("stage: encryption", flush=True)
        checked_path(output, directory=True)
        if any(output.iterdir()):
            raise ValueError("encrypted output must be empty")
        verify_inputs(recipient, age, age_fingerprint)
        subprocess.run([age, "--encrypt", "-R", str(recipient), "-o", str(partial), "-"], input=payload,
                       env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        verify_inputs(recipient, age, age_fingerprint)
        if not regular_bytes(partial, MAX_PAYLOAD_BYTES + 1024 * 1024):
            raise ValueError("encrypted output is empty")
        partial.replace(final)
        if github_output:
            with open(github_output, "a", encoding="utf-8") as command_file:
                command_file.write("payload_ready=true\n")
        print("result: " + manifest["status"], flush=True)
        return 0 if manifest["status"] == "success" else 1
    except BaseException:
        for path in (partial, final):
            if path is not None:
                try:
                    checked_path(path.parent, directory=True)
                    path.unlink(missing_ok=True)
                except BaseException:
                    pass
        print("result: failure", flush=True)
        return 1
    finally:
        source_token = None
        if scratch is not None:
            try:
                shutil.rmtree(scratch)
            except BaseException:
                pass


if __name__ == "__main__":
    sys.exit(main())

