"""Exercise privacy boundaries without networking, credentials, or a real age binary."""
import contextlib
import hashlib
import http.client
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import urllib.request
import urllib.error

ROOT = Path(__file__).resolve().parents[2]
DRIVER = ROOT / ".github/scripts/build.py"
driver = None
if DRIVER.exists():
    spec = importlib.util.spec_from_file_location("cloud_build_driver", DRIVER)
    driver = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(driver)


def github_environment():
    return {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", str(Path.home())),
        "SystemRoot": os.environ.get("SystemRoot", "C:\\Windows"),
        "GITHUB_ACTOR": "perry-999-nice",
        "GITHUB_TRIGGERING_ACTOR": "perry-999-nice",
        "GITHUB_REPOSITORY_OWNER": "perry-999-nice",
        "GITHUB_REPOSITORY": "perry-999-nice/douyin-redpacket-build",
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_WORKFLOW_REF": "perry-999-nice/douyin-redpacket-build/.github/workflows/build.yml@refs/heads/main",
        "GITHUB_WORKFLOW_SHA": "b" * 40,
        "GITHUB_SHA": "c" * 40,
        "GITHUB_RUN_ID": "1234",
        "GITHUB_RUN_ATTEMPT": "2",
        "AGE_BIN": sys.executable,
    }


class DriverCase(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(driver, "public wrapper has not been implemented")
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        # macOS /var is a symlink; production deliberately rejects symlink ancestors.
        self.root = Path(self.temporary.name).resolve()


class GuardTests(DriverCase):
    def test_tool_output_is_captured_and_oversized_output_is_rejected(self):
        self.assertTrue(callable(getattr(driver, "bounded_capture", None)), "bounded tool capture is not implemented")
        environment = driver.child_environment()
        result, captured = driver.bounded_capture([sys.executable, "-B", "-c", "print('version')"], environment)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(captured.strip(), b"version")
        with self.assertRaises(ValueError):
            driver.bounded_capture([sys.executable, "-B", "-c", "print('x' * 4097)"], environment)

    def test_encryption_executable_change_is_detected_without_executing_it(self):
        recipient = self.root / "recipient.txt"
        recipient.write_bytes((ROOT / "recipient.txt").read_bytes())
        executable = self.root / "age-test-fixture"
        executable.write_bytes(b"known fixture - never executed")
        expected = hashlib.sha256(b"known fixture - never executed").hexdigest()
        driver.verify_inputs(recipient, executable, expected)
        executable.write_bytes(b"modified fixture")
        with self.assertRaises(ValueError):
            driver.verify_inputs(recipient, executable, expected)

    def test_owner_manual_main_and_rerun_guards_reject_each_wrong_context(self):
        changes = {
            "GITHUB_ACTOR": "other", "GITHUB_TRIGGERING_ACTOR": "other",
            "GITHUB_REPOSITORY_OWNER": "other", "GITHUB_REPOSITORY": "other/build",
            "GITHUB_EVENT_NAME": "pull_request", "GITHUB_REF": "refs/heads/topic",
            "GITHUB_WORKFLOW_REF": "perry-999-nice/douyin-redpacket-build/.github/workflows/build.yml@refs/heads/topic",
        }
        for key, value in changes.items():
            with self.subTest(key=key):
                environment = github_environment()
                environment[key] = value
                with self.assertRaises(ValueError):
                    driver.validate_request("private", "a" * 40, environment)
        self.assertEqual(driver.validate_request("private", "A" * 40, github_environment()), "a" * 40)

    def test_private_build_rejects_incomplete_or_nonhex_source_sha(self):
        for sha in ("", "a" * 39, "a" * 41, "g" * 40, "a" * 39 + "\n", "../main"):
            with self.subTest(sha=repr(sha)), self.assertRaises(ValueError):
                driver.validate_request("private", sha, github_environment())
        with self.assertRaises(ValueError):
            driver.validate_request("unrecognized", "", github_environment())

    def test_child_environment_preserves_home_but_excludes_all_github_and_secret_channels(self):
        environment = github_environment()
        environment.update({
            "XZR_SOURCE_READ_TOKEN": "synthetic-source-token", "UNRELATED_SECRET": "synthetic-secret",
            "GITHUB_OUTPUT": "output-path", "GITHUB_ENV": "env-path", "GITHUB_PATH": "path-path",
            "GITHUB_STEP_SUMMARY": "summary-path", "ACTIONS_RUNTIME_TOKEN": "artifact-token",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "oidc-token", "GH_TOKEN": "gh-token",
            "GITHUB_TOKEN": "github-token", "XZR_SOURCE_SHA": "untrusted-parent-value",
        })
        actual = driver.child_environment(environment)
        self.assertEqual(actual["HOME"], environment["HOME"])
        self.assertEqual(actual["CI"], "true")
        for name in environment:
            if name.startswith(("GITHUB_", "ACTIONS_RUNTIME", "ACTIONS_ID_", "XZR_")) or name in {"GH_TOKEN", "UNRELATED_SECRET"}:
                self.assertNotIn(name, actual)

    def test_source_urls_reject_non_github_hosts_credentials_and_insecure_transport(self):
        for url in ("http://api.github.com/file", "https://api.github.com.evil.test/file",
                    "https://evil.test/file", "https://user:password@api.github.com/file",
                    "https://api.github.com:444/file", "https://api.github.com/file#fragment"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                driver.validate_source_url(url)
        driver.validate_source_url("https://api.github.com/repos/perry-999-nice/douyin-redpacket-module/tarball/" + "a" * 40)
        driver.validate_source_url("https://codeload.github.com/example/archive")

    def test_redirect_removes_authorization_before_codeload_and_rejects_external_host(self):
        request = urllib.request.Request("https://api.github.com/archive", headers={"Authorization": "Bearer synthetic"})
        handler = driver.SourceRedirectHandler()
        redirected = handler.redirect_request(request, None, 302, "Found", {}, "https://codeload.github.com/archive")
        self.assertIsNone(redirected.get_header("Authorization"))
        with self.assertRaises(ValueError):
            handler.redirect_request(request, None, 302, "Found", {}, "https://evil.test/archive")


class SourceArchiveTests(DriverCase):
    def test_invalid_source_tokens_are_rejected_before_any_request_without_echo(self):
        for token in (None, b"synthetic-token", 7, "", "SYNTHETIC_TOKEN_LF\n", "SYNTHETIC_TOKEN_CR\r", "SYNTHETIC_TOKEN_UNICODE密", "SYNTHETIC_TOKEN_NUL\0"):
            with self.subTest(kind=type(token).__name__):
                opened = []
                class Opener:
                    def open(self, request, timeout):
                        opened.append(True)
                        raise RuntimeError("request should not be reached")
                with mock.patch.object(driver.urllib.request, "build_opener", return_value=Opener()):
                    with self.assertRaises(Exception) as caught:
                        driver.download_source("a" * 40, token, self.root / "download")
                self.assertEqual(opened, [], "invalid credential reached request boundary")
                self.assertEqual(str(caught.exception), "source fetch failed")

    def archive(self, members):
        path = self.root / "source.tar.gz"
        with tarfile.open(path, "w:gz") as archive:
            for name, kind, data in members:
                item = tarfile.TarInfo(name)
                if kind == "file":
                    item.size = len(data)
                    archive.addfile(item, io.BytesIO(data))
                elif kind == "dir":
                    item.type = tarfile.DIRTYPE
                    archive.addfile(item)
                else:
                    item.type = tarfile.SYMTYPE if kind == "symlink" else tarfile.LNKTYPE
                    item.linkname = "../../outside"
                    archive.addfile(item)
        return path

    def test_archive_extracts_normal_github_single_root(self):
        path = self.archive([("owner-sha/", "dir", b""), ("owner-sha/scripts/build.sh", "file", b"safe")])
        destination = self.root / "source"
        destination.mkdir()
        source = driver.extract_source(path, destination)
        self.assertEqual((source / "scripts/build.sh").read_bytes(), b"safe")

    def test_archive_rejects_unsafe_paths_links_and_multiple_roots_before_writing(self):
        fixtures = [
            [("root/ok", "file", b"first"), (bad, "file", b"bad")]
            for bad in ("../outside", "/absolute", "root/../outside", "root\\escape", "C:/escape", "root//double", "other/file", "root/ok")
        ]
        fixtures += [[("root/link", kind, b"")] for kind in ("symlink", "hardlink")]
        for members in fixtures:
            with self.subTest(members=members):
                path = self.archive(members)
                destination = self.root / "source"
                destination.mkdir(exist_ok=True)
                with self.assertRaises(ValueError):
                    driver.extract_source(path, destination)
                self.assertEqual(list(destination.iterdir()), [])

    def test_archive_rejects_expanded_size_and_member_count(self):
        path = self.archive([("root/first", "file", b"12"), ("root/second", "file", b"34")])
        destination = self.root / "source"
        destination.mkdir()
        with mock.patch.object(driver, "MAX_SOURCE_BYTES", 3), self.assertRaises(ValueError):
            driver.extract_source(path, destination)
        with mock.patch.object(driver, "MAX_SOURCE_MEMBERS", 1), self.assertRaises(ValueError):
            driver.extract_source(path, destination)
        self.assertEqual(list(destination.iterdir()), [])

    def test_archive_rejects_negative_pax_sizes_and_nonzero_directory_size_before_writing(self):
        for number, (kind, size) in enumerate((("dir", -8), ("dir", 8))):
            with self.subTest(kind=kind, size=size):
                path = self.root / ("pax-" + str(number) + ".tar.gz")
                with tarfile.open(path, "w:gz", format=tarfile.PAX_FORMAT) as archive:
                    root = tarfile.TarInfo("root")
                    root.type = tarfile.DIRTYPE
                    archive.addfile(root)
                    item = tarfile.TarInfo("root/invalid")
                    item.type = tarfile.DIRTYPE if kind == "dir" else tarfile.REGTYPE
                    item.pax_headers = {"size": str(size)}
                    archive.addfile(item)
                    payload = tarfile.TarInfo("root/payload")
                    payload.size = 8
                    archive.addfile(payload, io.BytesIO(b"12345678"))
                destination = self.root / ("destination-" + str(number))
                destination.mkdir()
                limit = 64 if size > 0 else 4
                with mock.patch.object(driver, "MAX_SOURCE_BYTES", limit), self.assertRaises(ValueError):
                    driver.extract_source(path, destination)
                self.assertEqual(list(destination.iterdir()), [])

    def test_archive_rejects_preexisting_destination_content(self):
        path = self.archive([("root/file", "file", b"safe")])
        destination = self.root / "source"
        destination.mkdir()
        (destination / "old").write_bytes(b"stale")
        with self.assertRaises(ValueError):
            driver.extract_source(path, destination)
        self.assertEqual((destination / "old").read_bytes(), b"stale")

    def test_download_uses_private_fixed_commit_https_archive_and_limits_bytes(self):
        class Response(io.BytesIO):
            def geturl(self):
                return "https://codeload.github.com/perry-999-nice/douyin-redpacket-module/legacy.tar.gz/" + "a" * 40
        requests = []
        class Opener:
            def open(self, request, timeout):
                requests.append((request.full_url, request.get_header("Authorization"), timeout))
                return Response(b"archive")
        destination = self.root / "download"
        with mock.patch.object(driver.urllib.request, "build_opener", return_value=Opener()):
            driver.download_source("a" * 40, "synthetic-token", destination)
            self.assertEqual(destination.read_bytes(), b"archive")
            self.assertEqual(requests, [("https://api.github.com/repos/perry-999-nice/douyin-redpacket-module/tarball/" + "a" * 40, "Bearer synthetic-token", 90)])
            with mock.patch.object(driver, "MAX_SOURCE_BYTES", 3), self.assertRaises(ValueError):
                driver.download_source("a" * 40, "synthetic-token", self.root / "too-large")


class OutputTests(DriverCase):
    def populate(self):
        output = self.root / "build-output"
        output.mkdir()
        fixtures = {
            "XZRRedPacketBoundary.dylib": b"synthetic-dylib",
            "manifest.json": b'{"status":"success","boundary_only":true}',
            "toolchain.json": b'{"sdk":"synthetic"}',
            "validation.json": b'{"status":"success"}',
            "SHA256SUMS.txt": b"synthetic hash manifest\n",
        }
        for name, content in fixtures.items():
            (output / name).write_bytes(content)
        return output

    def test_only_the_five_fixed_boundary_outputs_can_be_collected(self):
        output = self.populate()
        collected = driver.collect_outputs(output, successful=True)
        self.assertEqual(set(collected), {"artifacts/" + name for name in (
            "XZRRedPacketBoundary.dylib", "manifest.json", "toolchain.json", "validation.json", "SHA256SUMS.txt")})
        (output / "private-source.m").write_text("source must not be collected", encoding="utf-8")
        with self.assertRaises(ValueError):
            driver.collect_outputs(output, successful=True)

    def test_failed_build_never_collects_a_boundary_binary(self):
        output = self.populate()
        collected = driver.collect_outputs(output, successful=False)
        self.assertNotIn("artifacts/XZRRedPacketBoundary.dylib", collected)
        (output / "validation.json").unlink()
        self.assertIn("artifacts/manifest.json", driver.collect_outputs(output, successful=False))
        with self.assertRaises(ValueError):
            driver.collect_outputs(output, successful=True)

    def test_output_directories_and_oversized_or_hardlinked_files_are_rejected(self):
        output = self.populate()
        with mock.patch.object(driver, "MAX_FILE_BYTES", 4), self.assertRaises(ValueError):
            driver.collect_outputs(output, successful=True)
        (output / "unexpected-directory").mkdir()
        with self.assertRaises(ValueError):
            driver.collect_outputs(output, successful=False)
        (output / "unexpected-directory").rmdir()
        linked = self.root / "linked"
        os.link(output / "manifest.json", linked)
        with self.assertRaises(ValueError):
            driver.collect_outputs(output, successful=False)

    def test_output_symlink_is_rejected(self):
        output = self.populate()
        original = output / "manifest.json"
        original.unlink()
        target = self.root / "outside.json"
        target.write_text("{}", encoding="utf-8")
        try:
            original.symlink_to(target)
        except OSError:
            self.skipTest("this host cannot create test symlinks")
        with self.assertRaises(ValueError):
            driver.collect_outputs(output, successful=False)

    def test_private_entrypoint_receives_only_absolute_output_and_noncredential_metadata(self):
        source = self.root / "source"
        source.mkdir()
        output = self.root / "output"
        output.mkdir()
        manifest = {"steps": []}
        captured = {}
        def child(command, **kwargs):
            captured.update(command=command, **kwargs)
            kwargs["stdout"].write("synthetic-private-command-output\n")
            return subprocess.CompletedProcess(command, 0)
        environment = driver.child_environment(github_environment())
        environment.update({"XZR_SOURCE_SHA": "a" * 40, "XZR_WORKFLOW_SHA": "b" * 40,
                            "XZR_RUN_ID": "1234", "XZR_RUN_ATTEMPT": "2"})
        with io.StringIO() as log, mock.patch.object(driver.subprocess, "run", side_effect=child), contextlib.redirect_stdout(io.StringIO()):
            driver.run_private(source, output, log, manifest, environment)
            self.assertIn("synthetic-private-command-output", log.getvalue())
        self.assertEqual(captured["command"], ["bash", "scripts/cloud-build.sh", str(output.absolute())])
        self.assertEqual(captured["cwd"], source)
        self.assertEqual(captured["stderr"], subprocess.STDOUT)
        self.assertEqual(captured["env"]["XZR_SOURCE_SHA"], "a" * 40)
        self.assertEqual(manifest["steps"], [{"name": "boundary-build", "status": "success"}])


class EndToEndTests(DriverCase):
    def execute(self, mode="sample-success", age_failure=False, cleanup_failure=False,
                change_recipient=False, bad_context=False, private_failure=False,
                source_token="synthetic-private-read-token", source_failure=None):
        recipient = self.root / "recipient.txt"
        recipient.write_bytes((ROOT / "recipient.txt").read_bytes())
        environment = github_environment()
        # An ordinary never-executed file avoids macOS Python symlink ancestry.
        age_fixture = self.root / "age-fixture"
        age_fixture.write_bytes(b"TEST-ONLY-AGE-FIXTURE-NOT-EXECUTABLE")
        environment["AGE_BIN"] = str(age_fixture)
        if mode == "private":
            environment["XZR_SOURCE_READ_TOKEN"] = source_token
            environment["ACTIONS_RUNTIME_TOKEN"] = "synthetic-artifact-token"
            environment["ACTIONS_ID_TOKEN_REQUEST_TOKEN"] = "synthetic-oidc-token"
        if bad_context:
            environment["GITHUB_ACTOR"] = "unauthorized"
        command_files = {}
        for name in ("GITHUB_OUTPUT", "GITHUB_ENV", "GITHUB_PATH", "GITHUB_STEP_SUMMARY"):
            path = self.root / name
            path.write_text("original\n", encoding="utf-8")
            environment[name] = str(path)
            command_files[name] = path
        workspace = self.root / "workspace"
        real_run = subprocess.run
        observations = {}
        archive_buffer = io.BytesIO()
        with tarfile.open(fileobj=archive_buffer, mode="w:gz") as archive:
            content = b"SYNTHETIC_SOURCE_MUST_NOT_BE_COLLECTED"
            item = tarfile.TarInfo("owner-sha/private-source.m")
            item.size = len(content)
            archive.addfile(item, io.BytesIO(content))
        archive_bytes = archive_buffer.getvalue()
        class SourceResponse(io.BytesIO):
            def geturl(self):
                return "https://codeload.github.com/perry-999-nice/douyin-redpacket-module/tar.gz/" + "a" * 40
        class SourceOpener:
            def open(self, request, timeout):
                observations["source_request_count"] = observations.get("source_request_count", 0) + 1
                if source_failure == "actual-header":
                    # putheader validates locally; no connect()/request()/network occurs.
                    connection = http.client.HTTPConnection("unused.invalid")
                    connection.putrequest("GET", "/")
                    connection.putheader("Authorization", request.get_header("Authorization"))
                    raise RuntimeError("synthetic token unexpectedly passed header validation")
                if source_failure == "header-exception":
                    raise ValueError("Authorization: Bearer " + source_token)
                if source_failure == "http-error":
                    raise urllib.error.HTTPError(request.full_url, 401, source_token, {}, None)
                if source_failure == "url-error":
                    raise urllib.error.URLError("Authorization: Bearer " + source_token)
                return SourceResponse(archive_bytes)
        def external(command, **kwargs):
            if len(command) > 1 and command[1] == "--version":
                kwargs["stdout"].write(b"v1.4.0\n")
                return subprocess.CompletedProcess(command, 0)
            if len(command) > 1 and command[1] == "--encrypt":
                observations["scratch_at_encryption"] = list(workspace.glob("private-*"))
                if age_failure:
                    raise subprocess.CalledProcessError(9, "synthetic-private-encryption-detail")
                partial = Path(command[command.index("-o") + 1])
                partial.write_bytes(b"TEST-ONLY-NOT-AGE\n" + kwargs["input"])
                observations["payload"] = kwargs["input"]
                return subprocess.CompletedProcess(command, 0)
            if command[:2] == ["bash", "scripts/cloud-build.sh"]:
                observations["private_child_environment"] = kwargs["env"]
                output_dir = Path(command[2])
                for name, data in {"XZRRedPacketBoundary.dylib": b"synthetic-boundary-binary",
                                   "manifest.json": b'{"boundary_only":true}', "toolchain.json": b'{}',
                                   "validation.json": b'{}', "SHA256SUMS.txt": b"synthetic\n"}.items():
                    (output_dir / name).write_bytes(data)
                kwargs["stdout"].write("SYNTHETIC_PRIVATE_BUILD_DETAIL\n")
                return subprocess.CompletedProcess(command, 5 if private_failure else 0)
            result = real_run(command, **kwargs)
            if change_recipient:
                recipient.write_text("tampered recipient\n", encoding="utf-8")
            return result
        real_rmtree = driver.shutil.rmtree
        def cleanup(path, *args, **kwargs):
            if cleanup_failure and Path(path).name.startswith("private-"):
                raise OSError("synthetic-private-cleanup-detail")
            return real_rmtree(path, *args, **kwargs)
        class NoSecretLookup(dict):
            def pop(self, key, *args):
                if key == "XZR_SOURCE_READ_TOKEN":
                    raise AssertionError("sample accessed source credential")
                return super().pop(key, *args)
            def get(self, key, *args):
                if key == "XZR_SOURCE_READ_TOKEN":
                    raise AssertionError("sample accessed source credential")
                return super().get(key, *args)
        console = io.StringIO()
        selected_environment = environment if mode == "private" else NoSecretLookup(environment)
        arguments = ["--mode", mode, "--recipient-file", str(recipient), "--workspace", str(workspace)]
        if mode == "private":
            arguments.extend(["--source-sha", "a" * 40])
        with mock.patch.object(driver.os, "environ", selected_environment), \
             mock.patch.object(driver.shutil, "which", return_value=str(age_fixture)), \
             mock.patch.object(driver.subprocess, "run", side_effect=external), \
             mock.patch.object(driver.urllib.request, "build_opener", return_value=SourceOpener()), \
             mock.patch.object(driver.shutil, "rmtree", side_effect=cleanup), \
             contextlib.redirect_stdout(console), contextlib.redirect_stderr(console):
            result = driver.main(arguments)
        return result, console.getvalue(), workspace, command_files, observations

    def assert_public_output(self, output):
        allowed = {"stage: validation", "stage: sample", "stage: source", "stage: boundary-build", "stage: packaging", "stage: encryption", "result: success", "result: failure"}
        self.assertTrue(set(output.splitlines()) <= allowed, output)
        self.assertNotIn("SYNTHETIC_PRIVATE_FAILURE", output)
        self.assertNotIn("Traceback", output)

    def inspect_payload(self, data):
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            self.assertEqual(set(archive.getnames()), {"manifest.json", "logs/build.log"})
            manifest = json.load(archive.extractfile("manifest.json"))
            log = archive.extractfile("logs/build.log").read()
            entry = manifest["files"][0]
            self.assertEqual(entry, {"path": "logs/build.log", "bytes": len(log), "sha256": hashlib.sha256(log).hexdigest()})
            return manifest, log

    def test_success_sample_captures_unmasked_output_and_file_command_attempts_privately(self):
        result, console, workspace, commands, observed = self.execute()
        self.assertEqual(result, 0)
        self.assert_public_output(console)
        self.assertEqual(observed["scratch_at_encryption"], [])
        self.assertTrue((workspace / "output/payload.tar.age").is_file())
        self.assertEqual(commands["GITHUB_OUTPUT"].read_text(), "original\npayload_ready=true\n")
        for name in ("GITHUB_ENV", "GITHUB_PATH", "GITHUB_STEP_SUMMARY"):
            self.assertEqual(commands[name].read_text(), "original\n")
        manifest, log = self.inspect_payload(observed["payload"])
        self.assertEqual(manifest["status"], "success")
        self.assertIn(b"stdout SYNTHETIC_PRIVATE_FAILURE_7a219e", log)
        self.assertIn(b"stderr SYNTHETIC_PRIVATE_FAILURE_7a219e", log)
        self.assertIsNone(manifest["source_sha"])
        self.assertEqual(manifest["workflow_sha"], "b" * 40)
        self.assertEqual(manifest["run_attempt"], "2")

    def test_failure_sample_keeps_detailed_failure_only_inside_packaged_log(self):
        result, console, workspace, commands, observed = self.execute(mode="sample-failure")
        self.assertEqual(result, 1)
        self.assert_public_output(console)
        self.assertTrue((workspace / "output/payload.tar.age").is_file())
        self.assertIn("payload_ready=true", commands["GITHUB_OUTPUT"].read_text())
        manifest, log = self.inspect_payload(observed["payload"])
        self.assertEqual(manifest["status"], "failure")
        self.assertEqual(manifest["steps"], [{"name": "sample", "status": "failure"}])
        self.assertIn(b"Traceback", log)
        self.assertIn(b"SYNTHETIC_PRIVATE_FAILURE", log)

    def test_encryption_failure_leaves_no_payload_or_upload_gate(self):
        result, console, workspace, commands, observed = self.execute(age_failure=True)
        self.assertEqual(result, 1)
        self.assert_public_output(console)
        self.assertFalse((workspace / "output/payload.tar.age").exists())
        self.assertFalse((workspace / "output/payload.tar.age.partial").exists())
        self.assertEqual(commands["GITHUB_OUTPUT"].read_text(), "original\n")
        self.assertEqual(observed["scratch_at_encryption"], [])

    def test_cleanup_failure_disables_encryption_and_upload_gate(self):
        result, console, workspace, commands, observed = self.execute(cleanup_failure=True)
        self.assertEqual(result, 1)
        self.assert_public_output(console)
        self.assertNotIn("payload", observed)
        self.assertFalse((workspace / "output/payload.tar.age").exists())
        self.assertEqual(commands["GITHUB_OUTPUT"].read_text(), "original\n")

    def test_recipient_change_during_child_execution_fails_closed(self):
        result, console, workspace, commands, observed = self.execute(change_recipient=True)
        self.assertEqual(result, 1)
        self.assert_public_output(console)
        self.assertFalse((workspace / "output/payload.tar.age").exists())
        self.assertEqual(commands["GITHUB_OUTPUT"].read_text(), "original\n")
        self.assertNotIn("payload", observed)

    def test_unauthorized_context_stops_before_workspace_or_encryption(self):
        result, console, workspace, commands, observed = self.execute(bad_context=True)
        self.assertEqual(result, 1)
        self.assertEqual(console, "stage: validation\nresult: failure\n")
        self.assertFalse(workspace.exists())
        self.assertEqual(observed, {})
        self.assertEqual(commands["GITHUB_OUTPUT"].read_text(), "original\n")

    def test_private_pipeline_wraps_only_allowed_outputs_and_current_provenance(self):
        result, console, workspace, commands, observed = self.execute(mode="private")
        self.assertEqual(result, 0)
        self.assert_public_output(console)
        self.assertNotIn("SYNTHETIC_PRIVATE_BUILD_DETAIL", console)
        self.assertEqual(observed["scratch_at_encryption"], [])
        child = observed["private_child_environment"]
        self.assertEqual(child["XZR_SOURCE_SHA"], "a" * 40)
        self.assertEqual(child["XZR_WORKFLOW_SHA"], "b" * 40)
        self.assertEqual(child["XZR_RUN_ID"], "1234")
        self.assertEqual(child["XZR_RUN_ATTEMPT"], "2")
        self.assertEqual(child.get("XZR_SOURCE_TRANSPORT"), "github-archive")
        self.assertFalse(any("TOKEN" in name or name.startswith("GITHUB_") for name in child))
        with tarfile.open(fileobj=io.BytesIO(observed["payload"]), mode="r:") as archive:
            self.assertEqual(set(archive.getnames()), {"manifest.json", "logs/build.log", "artifacts/XZRRedPacketBoundary.dylib",
                "artifacts/manifest.json", "artifacts/toolchain.json", "artifacts/validation.json", "artifacts/SHA256SUMS.txt"})
            manifest = json.load(archive.extractfile("manifest.json"))
            self.assertEqual(manifest["source_sha"], "a" * 40)
            self.assertEqual(manifest["source_repository"], "perry-999-nice/douyin-redpacket-module")
            self.assertEqual(manifest["steps"], [{"name": "source", "status": "success"}, {"name": "boundary-build", "status": "success"}])
            for entry in manifest["files"]:
                data = archive.extractfile(entry["path"]).read()
                self.assertEqual(len(data), entry["bytes"])
                self.assertEqual(hashlib.sha256(data).hexdigest(), entry["sha256"])
        self.assertNotIn(b"SYNTHETIC_SOURCE_MUST_NOT_BE_COLLECTED", observed["payload"])
        self.assertNotIn(b"synthetic-private-read-token", observed["payload"])

    def test_private_build_failure_has_encrypted_details_but_no_boundary_binary(self):
        result, console, workspace, commands, observed = self.execute(mode="private", private_failure=True)
        self.assertEqual(result, 1)
        self.assert_public_output(console)
        with tarfile.open(fileobj=io.BytesIO(observed["payload"]), mode="r:") as archive:
            self.assertNotIn("artifacts/XZRRedPacketBoundary.dylib", archive.getnames())
            manifest = json.load(archive.extractfile("manifest.json"))
            self.assertEqual(manifest["status"], "failure")
            self.assertEqual(manifest["steps"][-1], {"name": "boundary-build", "status": "failure"})
            log = archive.extractfile("logs/build.log").read()
            self.assertIn(b"SYNTHETIC_PRIVATE_BUILD_DETAIL", log)
            self.assertIn(b"CalledProcessError", log)
        self.assertIn("payload_ready=true", commands["GITHUB_OUTPUT"].read_text())

    def test_source_fetch_failures_package_only_fixed_status_and_never_credentials(self):
        scenarios = (
            ("SYNTHETIC_SOURCE_TOKEN_LF_417\n", "actual-header", False),
            ("SYNTHETIC_SOURCE_TOKEN_CR_417\r", "actual-header", False),
            ("SYNTHETIC_SOURCE_TOKEN_UNICODE_417密", "actual-header", False),
            ("SYNTHETIC_SOURCE_TOKEN_HEADER_417", "header-exception", True),
            ("SYNTHETIC_SOURCE_TOKEN_HTTP_417", "http-error", True),
            ("SYNTHETIC_SOURCE_TOKEN_URL_417", "url-error", True),
        )
        for number, (token, failure, request_expected) in enumerate(scenarios):
            with self.subTest(case=number):
                self.root = Path(self.temporary.name).resolve() / str(number)
                self.root.mkdir()
                result, console, workspace, commands, observed = self.execute(
                    mode="private", source_token=token, source_failure=failure)
                self.assertEqual(result, 1)
                self.assert_public_output(console)
                self.assertEqual(bool(observed.get("source_request_count")), request_expected)
                self.assertTrue((workspace / "output/payload.tar.age").is_file())
                manifest, log = self.inspect_payload(observed["payload"])
                self.assertEqual(manifest["status"], "failure")
                self.assertEqual(manifest["steps"], [{"name": "source", "status": "failure"}])
                self.assertEqual(log, b"source: failure\n")
                for forbidden in (b"SYNTHETIC_SOURCE_TOKEN", b"Authorization", b"Bearer", b"Traceback", b"HTTPError", b"ValueError"):
                    self.assertNotIn(forbidden, observed["payload"])
                    self.assertNotIn(forbidden.decode(), console)
                self.assertIn("payload_ready=true", commands["GITHUB_OUTPUT"].read_text())
                self.assertNotIn("private_child_environment", observed)


if __name__ == "__main__":
    unittest.main()

