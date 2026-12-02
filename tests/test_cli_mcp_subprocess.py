"""Real subprocess boundary tests for CLI flags and stdio MCP server pipes."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

from _env import clean_subprocess_env
from proviso.core.archive import archive as archive_bytes


def _sub_env(tmp_path: Path, **extra: str) -> dict[str, str]:
    defaults = {
        "PROVISO_DB": str(tmp_path / "sub_store.db"),
        "PROVISO_ARCHIVE": str(tmp_path / "sub_archive"),
        "PROVISO_PLUGINS_DIR": str(tmp_path / "plugins"),
        "PROVISO_LIMITS_FILE": str(tmp_path / "limits.conf"),
    }
    defaults.update(extra)
    return clean_subprocess_env(tmp_path, **defaults)


def test_subprocess_env_does_not_leak_parent_tokens(tmp_path, monkeypatch):
    """Parent developer tokens must never leak into child subprocesses."""
    monkeypatch.setenv("COURTLISTENER_TOKEN", "fake-cl-parent-token")
    monkeypatch.setenv("SOCRATA_APP_TOKEN", "fake-socrata-parent-token")
    monkeypatch.setenv("GEMINI_API_KEY", "fake-gemini-parent-key")

    env = _sub_env(tmp_path)
    assert "COURTLISTENER_TOKEN" not in env
    assert "SOCRATA_APP_TOKEN" not in env
    assert "GEMINI_API_KEY" not in env

    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import json, os; "
                "print(json.dumps({k: os.environ.get(k) for k in "
                "('COURTLISTENER_TOKEN', 'SOCRATA_APP_TOKEN', 'GEMINI_API_KEY')}))"
            ),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert proc.returncode == 0, proc.stderr
    seen = json.loads(proc.stdout)
    assert seen == {
        "COURTLISTENER_TOKEN": None,
        "SOCRATA_APP_TOKEN": None,
        "GEMINI_API_KEY": None,
    }


def test_cli_subprocess_doctor_sources_and_archive_verify(tmp_path):
    secret = "sk-live-secret-value-never-print"
    env = _sub_env(tmp_path, BRAVE_API_KEY=secret)

    # 1. `doctor --json` is read-only and never leaks secret strings or creates DBs
    doc_proc = subprocess.run(
        [sys.executable, "-m", "proviso.cli", "--json", "doctor"],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert doc_proc.returncode == 0, doc_proc.stderr
    assert secret not in doc_proc.stdout
    assert secret not in doc_proc.stderr
    doc = json.loads(doc_proc.stdout)
    assert doc["status"] == "ok"
    assert doc["web"]["active_provider"] == "brave"
    assert doc["web"]["keys"]["BRAVE_API_KEY"] is True
    assert doc["storage"]["db_exists"] is False
    assert not Path(env["PROVISO_DB"]).exists()
    assert not Path(env["PROVISO_ARCHIVE"]).exists()

    # 2. `sources --brief --json` and `sources web --json`
    brief_proc = subprocess.run(
        [sys.executable, "-m", "proviso.cli", "--json", "sources", "--brief"],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    from proviso.core.registry import BUILTIN_SPECS

    assert brief_proc.returncode == 0, brief_proc.stderr
    brief_items = json.loads(brief_proc.stdout)
    assert len(brief_items) == len(BUILTIN_SPECS)
    assert {item["name"] for item in brief_items} == {s.name for s in BUILTIN_SPECS}
    assert "not_searched" not in brief_items[0]
    assert "options" not in brief_items[0]

    web_proc = subprocess.run(
        [sys.executable, "-m", "proviso.cli", "--json", "sources", "web"],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert web_proc.returncode == 0, web_proc.stderr
    web_spec = json.loads(web_proc.stdout)
    assert "provider" in web_spec["options"]

    # 3. `archive verify --json`: clean -> exit 0, tampered -> exit 1
    arch_dir = Path(env["PROVISO_ARCHIVE"])
    rec = archive_bytes(b"clean evidence payload", "sample.txt", "https://example.org/doc", "test", archive_dir=arch_dir)

    clean_proc = subprocess.run(
        [sys.executable, "-m", "proviso.cli", "--json", "archive", "verify"],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert clean_proc.returncode == 0, clean_proc.stderr
    clean_rep = json.loads(clean_proc.stdout)
    assert clean_rep["entries"] == 1
    assert clean_rep["ok"] == 1
    assert clean_rep["mismatched"] == []

    Path(rec["path"]).write_bytes(b"tampered payload")
    bad_proc = subprocess.run(
        [sys.executable, "-m", "proviso.cli", "--json", "archive", "verify"],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert bad_proc.returncode == 1
    bad_rep = json.loads(bad_proc.stdout)
    assert len(bad_rep["mismatched"]) == 1

    # 4. `mcp --list-tools` exposes all 10 tools
    tools_proc = subprocess.run(
        [sys.executable, "-m", "proviso.cli", "mcp", "--list-tools"],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert tools_proc.returncode == 0
    tool_names = {t["name"] for t in json.loads(tools_proc.stdout)}
    assert "proviso_gate_get" in tool_names and len(tool_names) >= 11


def test_mcp_server_subprocess_stdio_pipes(tmp_path):
    secret = "mcp-secret-token-xyz"
    env = _sub_env(tmp_path, SAM_API_KEY=secret)
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "proviso_sources", "arguments": {"source": "web", "brief": True}},
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "proviso_doctor", "arguments": {}},
        },
    ]
    stdin_payload = "\n".join(json.dumps(m) for m in messages) + "\n"

    proc = subprocess.run(
        [sys.executable, "-m", "proviso.mcp_server"],
        input=stdin_payload,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert proc.returncode == 0, proc.stderr
    assert secret not in proc.stdout

    responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    by_id = {r["id"]: r for r in responses}
    assert set(by_id) == {1, 2, 3, 4}
    assert "VerifiedAbsence" in by_id[1]["result"]["instructions"]
    assert not (tmp_path / "home" / ".proviso" / "store.db").exists()
    resp_tools = {t["name"] for t in by_id[2]["result"]["tools"]}
    assert {
        "proviso_sources",
        "proviso_search",
        "proviso_gate_list",
        "proviso_gate_get",
        "proviso_feedback",
        "proviso_pack_manage",
    } <= resp_tools

    web_brief = json.loads(by_id[3]["result"]["content"][0]["text"])
    assert web_brief["name"] == "web"
    assert "not_searched" not in web_brief

    doc = json.loads(by_id[4]["result"]["content"][0]["text"])
    assert doc["source_keys"]["SAM_API_KEY"] is True


def test_cli_proviso_mcp_is_lazy_store_and_handles_invalid_jsonrpc(tmp_path):
    """`proviso mcp` CLI subcommand creates zero store.db on no-store/unknown tools and rejects non-dict JSON."""
    env = _sub_env(tmp_path)
    fb_file = tmp_path / "fb.md"
    env["PROVISO_FEEDBACK"] = str(fb_file)
    messages = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        json.dumps({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "proviso_feedback", "arguments": {"text": "cli mcp note"}},
        }),
        json.dumps({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "nonexistent_tool", "arguments": {}},
        }),
        "[1, 2, 3]",
    ]
    proc = subprocess.run(
        [sys.executable, "-m", "proviso.cli", "mcp"],
        input="\n".join(messages) + "\n",
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert proc.returncode == 0, proc.stderr
    assert not (tmp_path / "home" / ".proviso" / "store.db").exists()
    resps = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    by_id = {r.get("id"): r for r in resps}
    assert by_id[3]["result"]["isError"] is False
    assert fb_file.is_file()
    assert by_id[4]["result"]["isError"] is True
    assert by_id[None]["error"]["code"] == -32600


def test_proviso_mcp_subcommand_and_proviso_mcp_script_behave_identically(tmp_path):
    """#16: `proviso mcp` and `proviso-mcp` expose identical schemas, versions, and lazy --list-tools."""
    import proviso

    env = _sub_env(tmp_path)
    list_proc = subprocess.run(
        [sys.executable, "-m", "proviso.cli", "mcp", "--list-tools"],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert list_proc.returncode == 0, list_proc.stderr
    assert not (tmp_path / "home" / ".proviso" / "store.db").exists()
    listed = json.loads(list_proc.stdout)
    assert len(listed) >= 10

    payload = "\n".join([
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "proviso_doctor", "arguments": {}}}),
    ]) + "\n"

    p_cli = subprocess.run(
        [sys.executable, "-m", "proviso.cli", "mcp"],
        input=payload,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    p_mcp = subprocess.run(
        [sys.executable, "-m", "proviso.mcp_server"],
        input=payload,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert p_cli.returncode == 0, p_cli.stderr
    assert p_mcp.returncode == 0, p_mcp.stderr

    cli_by_id = {r["id"]: r for r in (json.loads(ln) for ln in p_cli.stdout.splitlines() if ln.strip())}
    mcp_by_id = {r["id"]: r for r in (json.loads(ln) for ln in p_mcp.stdout.splitlines() if ln.strip())}
    assert cli_by_id[1]["result"]["serverInfo"]["version"] == proviso.__version__
    assert cli_by_id[1] == mcp_by_id[1]
    assert cli_by_id[2] == mcp_by_id[2]
    assert cli_by_id[3] == mcp_by_id[3]
