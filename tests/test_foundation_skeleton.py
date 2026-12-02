"""Foundation tests verifying package structure, dependency boundaries, and entrypoints."""

from __future__ import annotations

import ast
import importlib
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

REPOSITORY_ROOT: Path = Path(__file__).resolve().parent.parent

REQUIRED_DOMAIN_MODULES: tuple[str, ...] = (
    "lanstream.protocol",
    "lanstream.security",
    "lanstream.transport",
    "lanstream.server",
    "lanstream.client",
    "lanstream.ui_bridge",
    "lanstream.web_ui",
)

PROHIBITED_PRODUCTION_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "bottle",
        "django",
        "fastapi",
        "flask",
        "pytest",
        "sanic",
        "socketio",
        "starlette",
        "tornado",
        "unittest",
        "uvicorn",
        "websockets",
        "wsproto",
    }
)


def collect_top_level_imports(python_file_path: Path) -> set[str]:
    """Return every top-level module name imported by the given Python source file."""
    syntax_tree = ast.parse(
        python_file_path.read_text(encoding="utf-8"),
        filename=str(python_file_path),
    )
    imported_module_names: set[str] = set()
    for syntax_node in ast.walk(syntax_tree):
        if isinstance(syntax_node, ast.Import):
            for import_alias in syntax_node.names:
                imported_module_names.add(import_alias.name.split(".")[0])
        elif isinstance(syntax_node, ast.ImportFrom) and syntax_node.module:
            imported_module_names.add(syntax_node.module.split(".")[0])
    return imported_module_names


def run_entrypoint_subprocess(
    entrypoint_script_path: Path,
    *command_line_arguments: str,
) -> subprocess.CompletedProcess[str]:
    """Run a top-level Python entrypoint script in a bounded subprocess."""
    return subprocess.run(
        [sys.executable, str(entrypoint_script_path), *command_line_arguments],
        cwd=REPOSITORY_ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )


def test_seven_domain_modules_import_cleanly() -> None:
    """All seven LanStream domain modules and static Web UI assets exist and import cleanly."""
    lanstream_package = importlib.import_module("lanstream")
    assert lanstream_package.APPLICATION_NAME == "LanStream"

    for domain_module_name in REQUIRED_DOMAIN_MODULES:
        imported_module = importlib.import_module(domain_module_name)
        assert imported_module is not None

    # Verify lanstream.ui_bridge imports cleanly in isolation without circular dependency errors.
    isolated_import_process = subprocess.run(
        [sys.executable, "-c", "import lanstream.ui_bridge"],
        cwd=REPOSITORY_ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert isolated_import_process.returncode == 0, isolated_import_process.stderr

    web_ui_module = importlib.import_module("lanstream.web_ui")
    assets_directory: Path = web_ui_module.WEB_UI_ASSETS_DIRECTORY
    assert assets_directory.is_dir()
    assert (assets_directory / "index.html").is_file()
    assert (assets_directory / "styles.css").is_file()
    assert (assets_directory / "application.js").is_file()


def test_production_modules_contain_no_prohibited_frameworks_or_test_imports() -> None:
    """Production Python files import zero prohibited HTTP/WebSocket frameworks or test modules."""
    lanstream_package_directory = REPOSITORY_ROOT / "lanstream"
    assert lanstream_package_directory.is_dir()

    production_python_files: list[Path] = sorted(lanstream_package_directory.rglob("*.py"))
    for top_level_entrypoint_name in ("server.py", "client.py"):
        entrypoint_path = REPOSITORY_ROOT / top_level_entrypoint_name
        assert entrypoint_path.is_file()
        production_python_files.append(entrypoint_path)

    assert len(production_python_files) >= 10

    for production_file_path in production_python_files:
        imported_modules = collect_top_level_imports(production_file_path)
        disallowed_matches = imported_modules.intersection(PROHIBITED_PRODUCTION_IMPORTS)
        assert not disallowed_matches, (
            f"{production_file_path.relative_to(REPOSITORY_ROOT)} imports prohibited modules: "
            f"{sorted(disallowed_matches)}"
        )


def test_server_entrypoint_starts_cleanly_and_validates_arguments() -> None:
    """Thin top-level server.py entrypoint handles --help, valid startup options, and invalid ports."""
    server_script_path = REPOSITORY_ROOT / "server.py"
    assert server_script_path.is_file()

    help_process = run_entrypoint_subprocess(server_script_path, "--help")
    assert help_process.returncode == 0
    assert "--control-port" in help_process.stdout
    assert "--data-port" in help_process.stdout
    assert "--discovery-port" in help_process.stdout
    assert "--storage-dir" in help_process.stdout
    assert "--reset" in help_process.stdout

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        storage_directory_path = Path(temporary_directory_name) / "server_data"
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as port_probe_socket:
            port_probe_socket.bind(("127.0.0.1", 0))
            ephemeral_control_port = int(port_probe_socket.getsockname()[1])
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_probe_socket:
            udp_probe_socket.bind(("127.0.0.1", 0))
            ephemeral_data_port = int(udp_probe_socket.getsockname()[1])

        with subprocess.Popen(
            [
                sys.executable,
                str(server_script_path),
                "--host",
                "127.0.0.1",
                "--control-port",
                str(ephemeral_control_port),
                "--data-port",
                str(ephemeral_data_port),
                "--discovery-port",
                "9102",
                "--storage-dir",
                str(storage_directory_path),
            ],
            cwd=REPOSITORY_ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ) as server_process:
            try:
                assert server_process.stdout is not None
                startup_banner_line = server_process.stdout.readline()
                assert "LanStream Server" in startup_banner_line
                assert f"127.0.0.1:{ephemeral_control_port}" in startup_banner_line
                assert f"127.0.0.1:{ephemeral_data_port}" in startup_banner_line

                with socket.create_connection(
                    ("127.0.0.1", ephemeral_control_port),
                    timeout=3.0,
                ):
                    pass
            finally:
                server_process.terminate()
                server_process.wait(timeout=5)

    invalid_port_process = run_entrypoint_subprocess(
        server_script_path,
        "--control-port",
        "70000",
    )
    assert invalid_port_process.returncode != 0


def test_client_entrypoint_starts_cleanly_and_binds_localhost_ui_bridge() -> None:
    """Thin top-level client.py entrypoint handles --help, custom --ui-port on 127.0.0.1, and invalid ports."""
    client_script_path = REPOSITORY_ROOT / "client.py"
    assert client_script_path.is_file()

    help_process = run_entrypoint_subprocess(client_script_path, "--help")
    assert help_process.returncode == 0
    assert "--ui-port" in help_process.stdout
    assert "--server-host" in help_process.stdout
    assert "--server-port" in help_process.stdout
    assert "--download-dir" in help_process.stdout

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as port_probe_socket:
        port_probe_socket.bind(("127.0.0.1", 0))
        ephemeral_ui_port = int(port_probe_socket.getsockname()[1])

    with subprocess.Popen(
        [
            sys.executable,
            str(client_script_path),
            "--ui-port",
            str(ephemeral_ui_port),
            "--server-host",
            "127.0.0.1",
            "--server-port",
            "9100",
        ],
        cwd=REPOSITORY_ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as client_process:
        try:
            assert client_process.stdout is not None
            startup_banner_line = client_process.stdout.readline()
            assert "LanStream Client" in startup_banner_line
            assert f"127.0.0.1:{ephemeral_ui_port}" in startup_banner_line

            with socket.create_connection(
                ("127.0.0.1", ephemeral_ui_port),
                timeout=3.0,
            ) as http_probe_socket:
                http_probe_socket.sendall(
                    (
                        "GET /api/events HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{ephemeral_ui_port}\r\n"
                        "Accept: text/event-stream\r\n\r\n"
                    ).encode("ascii")
                )
                raw_http_response = http_probe_socket.recv(4096)
                assert raw_http_response.startswith(b"HTTP/1.1 200 OK\r\n")
                assert b"text/event-stream" in raw_http_response
                assert b'"server_control_plane_port":9100' in raw_http_response
        finally:
            client_process.terminate()
            client_process.wait(timeout=5)

    invalid_port_process = run_entrypoint_subprocess(
        client_script_path,
        "--ui-port",
        "0",
    )
    assert invalid_port_process.returncode != 0
