"""Verify durable identity, relay discovery, and the selected publication capability."""
import argparse
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


def run_once(binary, directory, *, public_boards, relay_origin=None, hosted_relay=False):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    origin = f"http://127.0.0.1:{port}"
    environment = {
        key: value for key, value in os.environ.items()
        if not key.startswith(("RUSTY_", "LIGHTHOUSE_"))
    }
    environment["RUSTY_PUBLIC_ORIGIN"] = origin
    if relay_origin:
        environment["RUSTY_IROH_RELAY_ORIGIN"] = relay_origin
    if hosted_relay:
        environment["RUSTY_HOST_IROH_RELAY"] = "1"
        environment["RUSTY_CORS_ORIGINS"] = "https://test-tincanban.example"
        relay_origin = origin
    with tempfile.TemporaryFile() as logs:
        child = subprocess.Popen(
            [str(binary), str(directory), f"127.0.0.1:{port}"],
            env=environment, stdout=logs, stderr=logs,
        )
        try:
            deadline = time.monotonic() + 15
            while True:
                if child.poll() is not None:
                    raise AssertionError("Service exited before readiness")
                try:
                    with urllib.request.urlopen(origin + "/health", timeout=1) as response:
                        health = json.load(response)
                    break
                except (OSError, urllib.error.URLError):
                    if time.monotonic() >= deadline:
                        raise AssertionError("Service readiness timed out")
                    time.sleep(0.05)
            assert health["mode"] == "blind", health
            # Given a fresh Rusty, its original branding must be self-contained.
            with urllib.request.urlopen(origin + "/", timeout=2) as response:
                page = response.read().decode("utf-8")
            assert 'class="topbar"' in page and 'class="rusty-mark"' in page, page
            assert 'href="/assets/design-system.css"' in page, page
            assert "View Rusty logs" not in page
            for asset, mime in (
                ("design-system.css", "text/css"),
                ("typography.css", "text/css"),
                ("rusty-logo.webp", "image/webp"),
                ("rusty-head-32.png", "image/png"),
                ("fira-code-latin-wght.woff2", "font/woff2"),
                ("caveat-latin-wght.woff2", "font/woff2"),
                ("ink-surface-0.svg", "image/svg+xml"),
            ):
                with urllib.request.urlopen(origin + "/assets/" + asset, timeout=2) as response:
                    assert response.headers.get_content_type() == mime, asset
                    assert response.headers["X-Content-Type-Options"] == "nosniff", asset
                    assert response.read(), asset
            try:
                urllib.request.urlopen(origin + "/assets/service-key.json", timeout=2)
                raise AssertionError("Unknown assets must not expose storage files")
            except urllib.error.HTTPError as error:
                assert error.code == 404, error
            with urllib.request.urlopen(origin + "/.well-known/mesh-lighthouse", timeout=2) as response:
                descriptor = json.load(response)
            capabilities = descriptor["capabilities"]
            assert capabilities["modes"] == ["blind"], capabilities
            assert capabilities["applicationWrites"] is False, capabilities
            assert capabilities["classification"] is False, capabilities
            if public_boards:
                assert capabilities["publicBoardPublication"]["version"] == 1, capabilities
                assert descriptor["readers"]["publicBoardPublication"] == 1, descriptor
                assert health["readers"]["publicBoardPublication"] == 1, health
            else:
                assert "publicBoardPublication" not in capabilities, capabilities
                assert "publicBoardPublication" not in descriptor["readers"], descriptor
                assert "publicBoardPublication" not in health["readers"], health
                for path, method in (
                    ("/v1/public/challenges", "POST"),
                    ("/v1/public/boards/probe", "GET"),
                    ("/v1/public/boards/probe", "PUT"),
                    ("/v1/public/boards/probe/files", "PUT"),
                    ("/v1/public/boards/probe/files/1/digest", "GET"),
                ):
                    request = urllib.request.Request(origin + path, method=method)
                    try:
                        urllib.request.urlopen(request, timeout=2)
                        raise AssertionError(f"Unexpected publication route: {method} {path}")
                    except urllib.error.HTTPError as error:
                        assert error.code == 404, error
            assert descriptor["publicOrigin"] == origin, descriptor
            advertised_relay = capabilities.get("irohRelay")
            assert advertised_relay == ({"version": 1, "url": relay_origin} if relay_origin else None), advertised_relay
            if hosted_relay:
                with urllib.request.urlopen(origin + "/ping", timeout=2) as response:
                    assert response.status == 200
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                try:
                    connection.request("GET", "/relay", headers={
                        "Origin": environment["RUSTY_CORS_ORIGINS"], "Connection": "Upgrade", "Upgrade": "websocket",
                        "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version": "13",
                        "Sec-WebSocket-Protocol": "iroh-relay-v2",
                    })
                    upgraded = connection.getresponse()
                    assert upgraded.status == 101, upgraded.status
                    assert upgraded.getheader("Sec-WebSocket-Protocol") == "iroh-relay-v2"
                finally:
                    connection.close()
                try:
                    request = urllib.request.Request(origin + "/relay", headers={"Origin": "https://unconfigured.example"})
                    urllib.request.urlopen(request, timeout=2)
                    raise AssertionError("Unconfigured browser origin must not reach the relay")
                except urllib.error.HTTPError as error:
                    assert error.code == 403, error
            return descriptor["service"]
        except BaseException:
            logs.seek(0)
            sys.stderr.write(logs.read().decode("utf-8", errors="replace"))
            raise
        finally:
            if child.poll() is None:
                child.send_signal(signal.SIGINT)
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
            if child.returncode != 0:
                raise AssertionError(f"Service shutdown failed: {child.returncode}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--public-boards", action="store_true")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="rusty-process-smoke-") as directory:
        first = run_once(binary, Path(directory), public_boards=args.public_boards)
        second = run_once(binary, Path(directory), public_boards=args.public_boards,
                          relay_origin="https://relay.example.test")
        third = run_once(binary, Path(directory), public_boards=args.public_boards, hosted_relay=True)
        assert first == second == third, "Restart changed the durable service identity"
    print("Blind storage, configured discovery and durable restart passed")
