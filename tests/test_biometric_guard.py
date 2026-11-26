"""Unit tests for biometric verification guard and keyring integration."""

from __future__ import annotations

import subprocess
import sys
from unittest.mock import MagicMock, patch

import pytest
from mcp.types import CallToolRequest, CallToolRequestParams
from pydantic import ValidationError

from eboekhouden_mcp.biometric_guard import (
    BiometricHardwareUnavailable,
    BiometricVerificationDenied,
    clear_biometric_cache,
    format_write_prompt,
    get_biometric_cache_timestamp,
    verify_macos,
    verify_user_presence,
    verify_windows,
)
from eboekhouden_mcp.biometric_guard import (
    main as biometric_main,
)
from eboekhouden_mcp.config import MCPConfig
from eboekhouden_mcp.server import create_server
from eboekhouden_mcp.server import main as server_main

# ============================================================================
# 1. Prompt formatting tests
# ============================================================================


def test_format_write_prompt_invoice_with_explicit_amount():
    prompt = format_write_prompt(
        "create_invoice",
        {"amount": 1210.0, "relation_id": 42},
    )
    assert (
        prompt
        == "e-Boekhouden MCP: Approve POST Invoice for EUR 1,210.00 to Relation 42?"
    )


def test_format_write_prompt_invoice_computed_from_items():
    prompt = format_write_prompt(
        "create_invoice",
        {
            "relation_id": 10,
            "items": [
                {
                    "description": "Consulting",
                    "quantity": 10.0,
                    "price_per_unit": 100.0,
                },
                {"description": "VAT", "quantity": 1.0, "price_per_unit": 210.0},
            ],
        },
    )
    assert (
        prompt
        == "e-Boekhouden MCP: Approve POST Invoice for EUR 1,210.00 to Relation 10?"
    )


def test_format_write_prompt_invoice_without_amount():
    prompt = format_write_prompt("create_invoice", {"relation_id": 99})
    assert prompt == "e-Boekhouden MCP: Approve POST Invoice to Relation 99?"


def test_format_write_prompt_invoice_fallback_relation():
    prompt = format_write_prompt("create_invoice", {})
    assert prompt == "e-Boekhouden MCP: Approve POST Invoice to Relation [Relation]?"


def test_format_write_prompt_invoice_with_email():
    prompt = format_write_prompt(
        "create_invoice",
        {
            "relation_id": 70666663,
            "amount": 272.25,
            "email_template_id": 1332610,
        },
    )
    assert (
        prompt
        == "e-Boekhouden MCP: Approve POST & Email (Template 1332610) Invoice for EUR 272.25 to Relation 70666663?"
    )


def test_format_write_prompt_send_invoice():
    prompt = format_write_prompt(
        "send_invoice",
        {
            "invoice_id": 73143509,
            "recipient_email": "Xanderverbunt@gmail.com",
            "email_template_id": 1332610,
        },
    )
    assert (
        prompt
        == "e-Boekhouden MCP: Approve Send Invoice ID 73143509 to Xanderverbunt@gmail.com using Template 1332610?"
    )


def test_format_write_prompt_quote():
    prompt = format_write_prompt(
        "create_quote",
        {
            "relation_id": 70666369,
            "items": [
                {
                    "description": "Engineering",
                    "quantity": 10.0,
                    "price_per_unit": 125.0,
                }
            ],
        },
    )
    assert (
        prompt
        == "e-Boekhouden MCP: Approve POST Quote for EUR 1,250.00 (Relation 70666369)?"
    )
    prompt_update = format_write_prompt("update_quote", {"quote_id": 2490022})
    assert prompt_update == "e-Boekhouden MCP: Approve PUT Quote (Quote ID 2490022)?"
    prompt_del = format_write_prompt("delete_quote", {"quote_id": 2490022})
    assert prompt_del == "e-Boekhouden MCP: Approve DELETE delete_quote for ID 2490022?"


def test_format_write_prompt_time_and_invoice_update():
    """Verify prompt formatting for time projects, time entries, and invoice header updates."""
    p_proj = format_write_prompt("create_time_project", {"name": "26071E_BCKE"})
    assert p_proj == "e-Boekhouden MCP: Approve POST Time Project '26071E_BCKE'?"

    p_proj_upd = format_write_prompt(
        "update_time_project", {"project_id": 876343, "active": False}
    )
    assert (
        p_proj_upd
        == "e-Boekhouden MCP: Approve PUT Time Project ID 876343 (deactivate)?"
    )

    p_entry = format_write_prompt(
        "create_time_entry", {"project_id": 876343, "hours": 4.5}
    )
    assert (
        p_entry
        == "e-Boekhouden MCP: Approve POST Time Entry (4.5h for Project 876343)?"
    )

    p_entry_upd = format_write_prompt(
        "update_time_entry", {"entry_id": 28047685, "hours": 3.0}
    )
    assert p_entry_upd == "e-Boekhouden MCP: Approve PUT Time Entry ID 28047685 (3.0h)?"

    p_entry_del = format_write_prompt("delete_time_entry", {"entry_id": 28047685})
    assert (
        p_entry_del
        == "e-Boekhouden MCP: Approve DELETE delete_time_entry for ID 28047685?"
    )

    p_inv = format_write_prompt(
        "invoice_time_entries", {"entry_ids": [28047685, 28047687]}
    )
    assert p_inv == "e-Boekhouden MCP: Approve Invoicing 2 Time Entries?"

    p_inv_upd = format_write_prompt(
        "update_invoice", {"invoice_id": 73221294, "reference": "26071E"}
    )
    assert (
        p_inv_upd
        == "e-Boekhouden MCP: Approve PUT Invoice Header for Invoice ID 73221294 (Reference: 26071E)?"
    )

    p_inv_items = format_write_prompt(
        "update_invoice",
        {
            "invoice_id": 800100,
            "reference": "INV-1",
            "add_items": [{"description": "A"}, {"description": "B"}],
            "update_items": [{"id": 1}],
            "delete_item_ids": [99],
        },
    )
    assert (
        p_inv_items
        == "e-Boekhouden MCP: Approve PUT Invoice for Invoice ID 800100 (Reference: INV-1) [+2 add, ~1 update, -1 delete]?"
    )

    p_inv_replace = format_write_prompt(
        "update_invoice",
        {
            "invoice_id": 800100,
            "items": [{"description": "Only"}],
            "replace_items": True,
        },
    )
    assert (
        p_inv_replace
        == "e-Boekhouden MCP: Approve PUT Invoice for Invoice ID 800100 [replace 1 line(s)]?"
    )


def test_format_write_prompt_mutation_with_explicit_amount():
    prompt = format_write_prompt(
        "create_mutation",
        {"amount": 500.5, "ledger_id": 1000},
    )
    assert (
        prompt
        == "e-Boekhouden MCP: Approve POST Mutation of EUR 500.50 on Ledger 1000?"
    )


def test_format_write_prompt_mutation_computed_from_rows():
    prompt = format_write_prompt(
        "create_mutation",
        {
            "ledger_id": 2000,
            "rows": [
                {"amount": 150.0, "vat_code": "GEEN"},
                {"amount": -50.0, "vat_code": "GEEN"},
            ],
        },
    )
    assert (
        prompt
        == "e-Boekhouden MCP: Approve POST Mutation of EUR 200.00 on Ledger 2000?"
    )


def test_format_write_prompt_mutation_from_json_rows():
    prompt = format_write_prompt(
        "create_mutation",
        {
            "ledger_id": 3000,
            "rows_json": '[{"amount": 75.25, "vat_code": "GEEN"}]',
        },
    )
    assert (
        prompt == "e-Boekhouden MCP: Approve POST Mutation of EUR 75.25 on Ledger 3000?"
    )


def test_format_write_prompt_mutation_without_amount():
    prompt = format_write_prompt("create_mutation", {"ledger_id": 4000})
    assert prompt == "e-Boekhouden MCP: Approve POST Mutation on Ledger 4000?"


def test_format_write_prompt_deletions():
    assert (
        format_write_prompt("delete_relation", {"id": 12})
        == "e-Boekhouden MCP: Approve DELETE delete_relation for ID 12?"
    )
    assert (
        format_write_prompt("delete_product", {"id": 34})
        == "e-Boekhouden MCP: Approve DELETE delete_product for ID 34?"
    )
    assert (
        format_write_prompt("delete_cost_center", {"id": 56})
        == "e-Boekhouden MCP: Approve DELETE delete_cost_center for ID 56?"
    )
    assert (
        format_write_prompt("delete_member", {"id": 78})
        == "e-Boekhouden MCP: Approve DELETE delete_member for ID 78?"
    )


def test_format_write_prompt_general_tool():
    assert (
        format_write_prompt("create_product", {"name": "Product A"})
        == "e-Boekhouden MCP: Approve write tool 'create_product'?"
    )
    assert (
        format_write_prompt("update_ledger", {"code": "1000"})
        == "e-Boekhouden MCP: Approve write tool 'update_ledger'?"
    )


# ============================================================================
# 2. Windows verification tests
# ============================================================================


def _mock_proc(stdout: str = "", stderr: str = "", returncode: int = 0) -> MagicMock:
    proc = MagicMock()
    proc.stdout = stdout
    proc.stderr = stderr
    proc.returncode = returncode
    return proc


def test_verify_windows_success():
    with patch(
        "subprocess.run", return_value=_mock_proc(stdout="VerificationSucceeded")
    ):
        assert verify_windows("Test prompt") is True

    with patch("subprocess.run", return_value=_mock_proc(stdout="Verified")):
        assert verify_windows("Test prompt") is True


def test_verify_windows_canceled_or_exhausted():
    with (
        patch("subprocess.run", return_value=_mock_proc(stdout="Canceled")),
        pytest.raises(BiometricVerificationDenied, match="canceled or failed"),
    ):
        verify_windows("Test prompt")

    with (
        patch("subprocess.run", return_value=_mock_proc(stdout="RetriesExhausted")),
        pytest.raises(BiometricVerificationDenied, match="canceled or failed"),
    ):
        verify_windows("Test prompt")


def test_verify_windows_hardware_unavailable():
    for status in ("DeviceNotPresent", "NotConfiguredForUser", "DisabledByPolicy"):
        with (
            patch("subprocess.run", return_value=_mock_proc(stdout=status)),
            pytest.raises(BiometricHardwareUnavailable, match=status),
        ):
            verify_windows("Test prompt")

    with (
        patch("subprocess.run", return_value=_mock_proc(stdout="DeviceBusy")),
        pytest.raises(BiometricHardwareUnavailable, match="currently busy"),
    ):
        verify_windows("Test prompt")


def test_verify_windows_unexpected_output_fails_closed():
    with (
        patch("subprocess.run", return_value=_mock_proc(stdout="UnknownErrorState")),
        pytest.raises(BiometricVerificationDenied, match="UnknownErrorState"),
    ):
        verify_windows("Test prompt")


def test_verify_windows_timeout():
    with (
        patch(
            "subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="powershell", timeout=5),
        ),
        pytest.raises(BiometricVerificationDenied, match="timed out"),
    ):
        verify_windows("Test prompt", timeout_seconds=5)


def test_verify_windows_powershell_error():
    with (
        patch(
            "subprocess.run",
            return_value=_mock_proc(stderr="Script execution blocked", returncode=1),
        ),
        pytest.raises(BiometricHardwareUnavailable, match="Script execution blocked"),
    ):
        verify_windows("Test prompt")


def test_verify_windows_powershell_not_found():
    with (
        patch("subprocess.run", side_effect=FileNotFoundError("No powershell")),
        pytest.raises(BiometricHardwareUnavailable, match="not found"),
    ):
        verify_windows("Test prompt")


def test_verify_windows_topmost_presence_invocation():
    from eboekhouden_mcp.biometric_guard import WINDOWS_USER_CONSENT_PS

    with patch(
        "subprocess.run", return_value=_mock_proc(stdout="VerificationSucceeded")
    ) as mock_run:
        assert verify_windows("High presence prompt") is True
        cmd = mock_run.call_args[0][0]
        assert "-Sta" in cmd
        assert "-WindowStyle" in cmd
        assert "Hidden" in cmd
        assert "Win32ConsentHelper" in WINDOWS_USER_CONSENT_PS
        assert "39E050C3-4E74-441A-8DC0-B81104DF949C" in WINDOWS_USER_CONSENT_PS
        assert "Credential Dialog Xaml Host" in WINDOWS_USER_CONSENT_PS
        assert "$backdrop.TopMost = $true" in WINDOWS_USER_CONSENT_PS


# ============================================================================
# 3. macOS verification tests
# ============================================================================


def test_verify_macos_swift_success():
    with (
        patch("shutil.which", return_value="/usr/bin/swift"),
        patch("subprocess.run", return_value=_mock_proc(returncode=0)),
    ):
        assert verify_macos("Approve action") is True


def test_verify_macos_swift_canceled():
    with (
        patch("shutil.which", return_value="/usr/bin/swift"),
        patch("subprocess.run", return_value=_mock_proc(returncode=1)),
        pytest.raises(BiometricVerificationDenied, match="canceled or failed"),
    ):
        verify_macos("Approve action")


def test_verify_macos_swift_unavailable_falls_back_to_osascript():
    with (
        patch("shutil.which", return_value="/usr/bin/swift"),
        patch(
            "subprocess.run",
            side_effect=[_mock_proc(returncode=2), _mock_proc(returncode=0)],
        ),
    ):
        assert verify_macos("Approve action") is True


def test_verify_macos_without_swift_uses_osascript():
    with (
        patch("shutil.which", return_value=None),
        patch("os.path.exists", return_value=False),
        patch("subprocess.run", return_value=_mock_proc(returncode=0)),
    ):
        assert verify_macos("Approve action") is True


def test_verify_macos_osascript_user_cancel():
    with (
        patch("shutil.which", return_value=None),
        patch("os.path.exists", return_value=False),
        patch("subprocess.run", return_value=_mock_proc(returncode=1)),
        pytest.raises(BiometricVerificationDenied, match="canceled or failed"),
    ):
        verify_macos("Approve action")


def test_verify_macos_timeout():
    with (
        patch("shutil.which", return_value="/usr/bin/swift"),
        patch(
            "subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="swift", timeout=10),
        ),
        pytest.raises(BiometricVerificationDenied, match="timed out"),
    ):
        verify_macos("Approve action", timeout_seconds=10)


def test_verify_macos_missing_osascript():
    with (
        patch("shutil.which", return_value=None),
        patch("os.path.exists", return_value=False),
        patch("subprocess.run", side_effect=FileNotFoundError("No osascript")),
        pytest.raises(BiometricHardwareUnavailable, match="osascript not found"),
    ):
        verify_macos("Approve action")


# ============================================================================
# 4. Cross-platform dispatch and fail-closed tests
# ============================================================================


def test_verify_user_presence_dispatches_by_platform():
    with (
        patch("sys.platform", "win32"),
        patch(
            "eboekhouden_mcp.biometric_guard.verify_windows", return_value=True
        ) as mock_win,
    ):
        assert verify_user_presence("Win prompt") is True
        mock_win.assert_called_once_with("Win prompt", timeout_seconds=60)

    with (
        patch("sys.platform", "darwin"),
        patch(
            "eboekhouden_mcp.biometric_guard.verify_macos", return_value=True
        ) as mock_mac,
    ):
        assert verify_user_presence("Mac prompt") is True
        mock_mac.assert_called_once_with("Mac prompt", timeout_seconds=60)


def test_verify_user_presence_fails_closed_on_linux_and_unsupported():
    for unsupported in ("linux", "linux2", "freebsd", "sunos5"):
        with (
            patch("sys.platform", unsupported),
            pytest.raises(
                BiometricHardwareUnavailable, match="not supported or unavailable"
            ),
        ):
            verify_user_presence("Prompt")


# ============================================================================
# 5. Keyring token fallback tests
# ============================================================================


def test_keyring_fallback_populates_secret_token():
    with patch(
        "keyring.get_password", return_value="vault-token-12345"
    ) as mock_keyring:
        config = MCPConfig(_env_file=None)
        mock_keyring.assert_called_once_with("eboekhouden_mcp", "secret_token")
        assert config.secret_token.get_secret_value() == "vault-token-12345"


def test_keyring_fallback_custom_service_name():
    with patch(
        "keyring.get_password", return_value="custom-vault-token"
    ) as mock_keyring:
        config = MCPConfig(keyring_service_name="custom_accounting_app", _env_file=None)
        mock_keyring.assert_called_once_with("custom_accounting_app", "secret_token")
        assert config.secret_token.get_secret_value() == "custom-vault-token"


def test_keyring_fallback_fails_when_token_empty_and_keyring_empty():
    with (
        patch("keyring.get_password", return_value=None),
        pytest.raises(ValidationError),
    ):
        MCPConfig(_env_file=None)


def test_keyring_not_consulted_when_secret_token_explicitly_provided():
    with patch("keyring.get_password") as mock_keyring:
        config = MCPConfig(secret_token="direct-token", _env_file=None)
        assert config.secret_token.get_secret_value() == "direct-token"
        mock_keyring.assert_not_called()


def test_keyring_exception_handled_gracefully():
    with (
        patch("keyring.get_password", side_effect=RuntimeError("Keyring locked")),
        pytest.raises(ValidationError),
    ):
        MCPConfig(_env_file=None)


# ============================================================================
# 6. Server integration tests with require_biometric
# ============================================================================


@pytest.mark.asyncio
async def test_server_write_gate_biometric_success():
    config = MCPConfig(
        secret_token="test-token",
        enable_write_tools=True,
        require_biometric=True,
        _env_file=None,
    )
    server = create_server(config)

    with (
        patch(
            "eboekhouden_mcp.server.verify_user_presence", return_value=True
        ) as mock_verify,
        patch("eboekhouden.services.relation.RelationService.delete") as mock_delete,
    ):
        result = await server.request_handlers[CallToolRequest](
            CallToolRequest(
                params=CallToolRequestParams(
                    name="delete_relation",
                    arguments={"id": 42, "confirm": True},
                )
            )
        )
        assert result.root.isError is not True
        mock_verify.assert_called_once_with(
            "e-Boekhouden MCP: Approve DELETE delete_relation for ID 42?",
            ttl_seconds=300,
        )
        mock_delete.assert_called_once_with(42)


@pytest.mark.asyncio
async def test_server_write_gate_biometric_denied():
    config = MCPConfig(
        secret_token="test-token",
        enable_write_tools=True,
        require_biometric=True,
        _env_file=None,
    )
    server = create_server(config)

    with patch(
        "eboekhouden_mcp.server.verify_user_presence",
        side_effect=BiometricVerificationDenied("User canceled verification."),
    ):
        result = await server.request_handlers[CallToolRequest](
            CallToolRequest(
                params=CallToolRequestParams(
                    name="delete_relation",
                    arguments={"id": 42, "confirm": True},
                )
            )
        )
        assert result.root.isError is True
        text = result.root.content[0].text
        assert "Biometric verification denied" in text
        assert "User canceled verification." in text
        assert "delete_relation" in text


@pytest.mark.asyncio
async def test_server_write_gate_biometric_hardware_unavailable():
    config = MCPConfig(
        secret_token="test-token",
        enable_write_tools=True,
        require_biometric=True,
        _env_file=None,
    )
    server = create_server(config)

    with patch(
        "eboekhouden_mcp.server.verify_user_presence",
        side_effect=BiometricHardwareUnavailable("Device not configured."),
    ):
        result = await server.request_handlers[CallToolRequest](
            CallToolRequest(
                params=CallToolRequestParams(
                    name="delete_relation",
                    arguments={"id": 42, "confirm": True},
                )
            )
        )
        assert result.root.isError is True
        text = result.root.content[0].text
        assert "Biometric verification denied" in text
        assert "Device not configured." in text


@pytest.mark.asyncio
async def test_server_write_gate_bypassed_when_require_biometric_false():
    config = MCPConfig(
        secret_token="test-token",
        enable_write_tools=True,
        require_biometric=False,
        _env_file=None,
    )
    server = create_server(config)

    with (
        patch("eboekhouden_mcp.server.verify_user_presence") as mock_verify,
        patch("eboekhouden.services.relation.RelationService.delete") as mock_delete,
    ):
        result = await server.request_handlers[CallToolRequest](
            CallToolRequest(
                params=CallToolRequestParams(
                    name="delete_relation",
                    arguments={"id": 100, "confirm": True},
                )
            )
        )
        assert result.root.isError is not True
        mock_verify.assert_not_called()
        mock_delete.assert_called_once_with(100)


@pytest.mark.asyncio
async def test_read_tools_never_trigger_biometric_check():
    config = MCPConfig(
        secret_token="test-token",
        require_biometric=True,
        _env_file=None,
    )
    server = create_server(config)

    with patch("eboekhouden_mcp.server.verify_user_presence") as mock_verify:
        await server.request_handlers[CallToolRequest](
            CallToolRequest(
                params=CallToolRequestParams(
                    name="list_relations",
                    arguments={"limit": 5},
                )
            )
        )
        # Even if API connection fails, biometric verification was never called
        mock_verify.assert_not_called()


# ============================================================================
# 7. CLI entrypoint tests
# ============================================================================


def test_biometric_guard_cli_success(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["biometric_guard", "--test"])
    with (
        patch(
            "eboekhouden_mcp.biometric_guard.verify_user_presence", return_value=True
        ),
        patch("sys.exit") as mock_exit,
    ):
        biometric_main()
        mock_exit.assert_called_once_with(0)


def test_biometric_guard_cli_denied(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["biometric_guard", "--test"])
    with (
        patch(
            "eboekhouden_mcp.biometric_guard.verify_user_presence",
            side_effect=BiometricVerificationDenied("Canceled"),
        ),
        patch("sys.exit") as mock_exit,
    ):
        biometric_main()
        mock_exit.assert_called_once_with(1)


def test_biometric_guard_cli_unavailable(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["biometric_guard", "--test"])
    with (
        patch(
            "eboekhouden_mcp.biometric_guard.verify_user_presence",
            side_effect=BiometricHardwareUnavailable("No device"),
        ),
        patch("sys.exit") as mock_exit,
    ):
        biometric_main()
        mock_exit.assert_called_once_with(2)


def test_server_cli_test_biometric_flag_success(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["eboekhouden-mcp", "--test-biometric"])
    with patch(
        "eboekhouden_mcp.server.verify_user_presence", return_value=True
    ) as mock_verify:
        # Should return cleanly without raising SystemExit or launching server
        server_main()
        mock_verify.assert_called_once()


def test_server_cli_test_biometric_flag_denied(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["eboekhouden-mcp", "--test-biometric"])
    with patch(
        "eboekhouden_mcp.server.verify_user_presence",
        side_effect=BiometricVerificationDenied("User rejected"),
    ):
        with pytest.raises(SystemExit) as exc_info:
            server_main()
        assert exc_info.value.code == 1


def test_server_cli_test_biometric_flag_unavailable(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["eboekhouden-mcp", "--test-biometric"])
    with patch(
        "eboekhouden_mcp.server.verify_user_presence",
        side_effect=BiometricHardwareUnavailable("Hardware disabled"),
    ):
        with pytest.raises(SystemExit) as exc_info:
            server_main()
        assert exc_info.value.code == 2


def test_server_cli_test_biometric_flag_generic_exception(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["eboekhouden-mcp", "--test-biometric"])
    with patch(
        "eboekhouden_mcp.server.verify_user_presence",
        side_effect=RuntimeError("Unexpected OS crash"),
    ):
        with pytest.raises(SystemExit) as exc_info:
            server_main()
        assert exc_info.value.code == 3


def test_biometric_guard_cli_generic_exception(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["biometric_guard", "--test"])
    with (
        patch(
            "eboekhouden_mcp.biometric_guard.verify_user_presence",
            side_effect=RuntimeError("Unexpected error"),
        ),
        patch("sys.exit") as mock_exit,
    ):
        biometric_main()
        mock_exit.assert_called_once_with(3)


def test_format_write_prompt_resilience_to_malformed_values():
    from eboekhouden_mcp.biometric_guard import _format_currency

    assert _format_currency(None) is None
    assert _format_currency("not_numeric") == "not_numeric"

    # Malformed invoice amount
    res = format_write_prompt(
        "create_invoice", {"amount": "bad_number", "relation_id": 10}
    )
    assert res == "e-Boekhouden MCP: Approve POST Invoice to Relation 10?"

    # Malformed invoice items
    res = format_write_prompt(
        "create_invoice",
        {"relation_id": 10, "items": [{"price_per_unit": "invalid"}]},
    )
    assert res == "e-Boekhouden MCP: Approve POST Invoice to Relation 10?"

    # Malformed mutation amount
    res = format_write_prompt(
        "create_mutation", {"amount": "bad_number", "ledger_id": 20}
    )
    assert res == "e-Boekhouden MCP: Approve POST Mutation on Ledger 20?"

    # Malformed mutation JSON rows
    res = format_write_prompt(
        "create_mutation",
        {"rows_json": "not valid json {", "ledger_id": 30},
    )
    assert res == "e-Boekhouden MCP: Approve POST Mutation on Ledger 30?"

    # Mutation rows as single dict
    res = format_write_prompt(
        "create_mutation",
        {"rows": {"amount": 42.50, "vat_code": "GEEN"}, "ledger_id": 40},
    )
    assert res == "e-Boekhouden MCP: Approve POST Mutation of EUR 42.50 on Ledger 40?"

    # Mutation rows with non-numeric amount
    res = format_write_prompt(
        "create_mutation",
        {"rows": [{"amount": "not_numeric"}], "ledger_id": 50},
    )
    assert res == "e-Boekhouden MCP: Approve POST Mutation on Ledger 50?"


def test_verify_macos_swift_exception_falls_back_to_osascript():
    with (
        patch("shutil.which", return_value="/usr/bin/swift"),
        patch(
            "subprocess.run",
            side_effect=[
                OSError("Swift crashed"),
                _mock_proc(returncode=0),
            ],
        ),
    ):
        assert verify_macos("Approve action") is True


def test_verify_macos_osascript_timeout():
    from eboekhouden_mcp.biometric_guard import _verify_macos_osascript

    with (
        patch(
            "subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="osascript", timeout=15),
        ),
        pytest.raises(BiometricVerificationDenied, match="timed out"),
    ):
        _verify_macos_osascript("Approve action", timeout_seconds=15)


# ============================================================================
# 8. Biometric TTL Cache & Batch Approval Window Tests
# ============================================================================


def test_verify_user_presence_ttl_cache_avoids_subsequent_prompts():
    """First call prompts the OS; subsequent calls within TTL succeed without OS prompt."""
    with (
        patch("sys.platform", "darwin"),
        patch(
            "eboekhouden_mcp.biometric_guard.verify_macos", return_value=True
        ) as mock_mac,
    ):
        # First call triggers prompt and populates cache
        assert verify_user_presence("Prompt 1", ttl_seconds=300) is True
        assert mock_mac.call_count == 1

        # Second call within TTL reuses cache
        assert verify_user_presence("Prompt 2", ttl_seconds=300) is True
        assert mock_mac.call_count == 1


def test_verify_user_presence_expires_after_ttl():
    """After TTL expires, the next verification triggers OS prompt again."""
    current_time = [1000.0]

    def mock_monotonic() -> float:
        return current_time[0]

    with (
        patch("sys.platform", "darwin"),
        patch(
            "eboekhouden_mcp.biometric_guard.verify_macos", return_value=True
        ) as mock_mac,
        patch("time.monotonic", side_effect=mock_monotonic),
    ):
        # Call 1 at t=1000
        assert verify_user_presence("Prompt 1", ttl_seconds=300) is True
        assert mock_mac.call_count == 1

        # Call 2 at t=1100 (within 300s window) -> cached
        current_time[0] = 1100.0
        assert verify_user_presence("Prompt 2", ttl_seconds=300) is True
        assert mock_mac.call_count == 1

        # Call 3 at t=1301 (>300s elapsed) -> prompts OS again
        current_time[0] = 1301.0
        assert verify_user_presence("Prompt 3", ttl_seconds=300) is True
        assert mock_mac.call_count == 2


def test_verify_user_presence_ttl_zero_prompts_every_call():
    """ttl_seconds=0 disables cache and prompts OS on every call."""
    with (
        patch("sys.platform", "darwin"),
        patch(
            "eboekhouden_mcp.biometric_guard.verify_macos", return_value=True
        ) as mock_mac,
    ):
        assert verify_user_presence("Prompt 1", ttl_seconds=0) is True
        assert mock_mac.call_count == 1
        assert get_biometric_cache_timestamp() is None

        assert verify_user_presence("Prompt 2", ttl_seconds=0) is True
        assert mock_mac.call_count == 2
        assert get_biometric_cache_timestamp() is None


def test_verify_user_presence_denied_clears_cache():
    """A failed or denied verification clears the cache timestamp and raises error."""
    with (
        patch("sys.platform", "darwin"),
        patch("eboekhouden_mcp.biometric_guard.verify_macos") as mock_mac,
    ):
        # 1. Warm cache
        mock_mac.return_value = True
        assert verify_user_presence("Warm cache", ttl_seconds=300) is True
        assert get_biometric_cache_timestamp() is not None

        # 2. Denied call (e.g. forced by ttl=0 or expiration)
        mock_mac.side_effect = BiometricVerificationDenied("User clicked Cancel")
        with pytest.raises(BiometricVerificationDenied, match="User clicked Cancel"):
            verify_user_presence("Denied", ttl_seconds=0)

        # 3. Cache timestamp is now cleared
        assert get_biometric_cache_timestamp() is None


def test_clear_biometric_cache_helper():
    """Explicitly calling clear_biometric_cache resets the cached timestamp."""
    with (
        patch("sys.platform", "darwin"),
        patch("eboekhouden_mcp.biometric_guard.verify_macos", return_value=True),
    ):
        assert verify_user_presence("Warm cache", ttl_seconds=300) is True
        assert get_biometric_cache_timestamp() is not None

        clear_biometric_cache()
        assert get_biometric_cache_timestamp() is None


def test_config_biometric_ttl_validation():
    """MCPConfig validates biometric_ttl_seconds ge=0 and env loading."""
    config = MCPConfig(
        secret_token="dummy-token", biometric_ttl_seconds=600, _env_file=None
    )
    assert config.biometric_ttl_seconds == 600

    config_zero = MCPConfig(
        secret_token="dummy-token", biometric_ttl_seconds=0, _env_file=None
    )
    assert config_zero.biometric_ttl_seconds == 0

    with pytest.raises(ValidationError):
        MCPConfig(secret_token="dummy-token", biometric_ttl_seconds=-1, _env_file=None)


@pytest.mark.asyncio
async def test_server_batch_approval_window_single_prompt_for_multiple_writes():
    """Multiple sequential write tool calls within biometric_ttl_seconds trigger only 1 OS prompt."""
    config = MCPConfig(
        secret_token="test-token",
        enable_write_tools=True,
        require_biometric=True,
        biometric_ttl_seconds=300,
        _env_file=None,
    )
    server = create_server(config)

    with (
        patch("sys.platform", "darwin"),
        patch(
            "eboekhouden_mcp.biometric_guard.verify_macos", return_value=True
        ) as mock_mac,
        patch("eboekhouden.services.relation.RelationService.delete") as mock_delete,
    ):
        # Call 1: triggers prompt
        res1 = await server.request_handlers[CallToolRequest](
            CallToolRequest(
                params=CallToolRequestParams(
                    name="delete_relation",
                    arguments={"id": 101, "confirm": True},
                )
            )
        )
        assert res1.root.isError is not True
        assert mock_mac.call_count == 1

        # Call 2: within TTL, succeeds without second OS prompt
        res2 = await server.request_handlers[CallToolRequest](
            CallToolRequest(
                params=CallToolRequestParams(
                    name="delete_relation",
                    arguments={"id": 102, "confirm": True},
                )
            )
        )
        assert res2.root.isError is not True
        assert mock_mac.call_count == 1  # Still 1!

        # Call 3: within TTL, succeeds without second OS prompt
        res3 = await server.request_handlers[CallToolRequest](
            CallToolRequest(
                params=CallToolRequestParams(
                    name="delete_relation",
                    arguments={"id": 103, "confirm": True},
                )
            )
        )
        assert res3.root.isError is not True
        assert mock_mac.call_count == 1  # Still 1!
        assert mock_delete.call_count == 3


@pytest.mark.asyncio
async def test_server_concurrent_batch_writes_trigger_only_one_os_prompt():
    """Concurrent write tool calls dispatched in a batch await the lock and trigger exactly 1 OS prompt."""
    import asyncio

    config = MCPConfig(
        secret_token="test-token",
        enable_write_tools=True,
        require_biometric=True,
        biometric_ttl_seconds=300,
        _env_file=None,
    )
    server = create_server(config)

    def slow_verify_macos(prompt, timeout_seconds=60):
        import time

        time.sleep(0.05)  # Simulate user taking 50ms to touch sensor
        return True

    with (
        patch("sys.platform", "darwin"),
        patch(
            "eboekhouden_mcp.biometric_guard.verify_macos",
            side_effect=slow_verify_macos,
        ) as mock_mac,
        patch("eboekhouden.services.relation.RelationService.delete"),
    ):
        # Dispatch 5 calls concurrently
        tasks = [
            server.request_handlers[CallToolRequest](
                CallToolRequest(
                    params=CallToolRequestParams(
                        name="delete_relation",
                        arguments={"id": 200 + i, "confirm": True},
                    )
                )
            )
            for i in range(5)
        ]
        results = await asyncio.gather(*tasks)

        for res in results:
            assert res.root.isError is not True

        # Exactly 1 OS prompt was shown across all 5 concurrent calls!
        assert mock_mac.call_count == 1


@pytest.mark.asyncio
async def test_server_biometric_ttl_zero_prompts_on_every_write():
    """When biometric_ttl_seconds=0, every write tool call prompts the OS."""
    config = MCPConfig(
        secret_token="test-token",
        enable_write_tools=True,
        require_biometric=True,
        biometric_ttl_seconds=0,
        _env_file=None,
    )
    server = create_server(config)

    with (
        patch("sys.platform", "darwin"),
        patch(
            "eboekhouden_mcp.biometric_guard.verify_macos", return_value=True
        ) as mock_mac,
        patch("eboekhouden.services.relation.RelationService.delete"),
    ):
        res1 = await server.request_handlers[CallToolRequest](
            CallToolRequest(
                params=CallToolRequestParams(
                    name="delete_relation",
                    arguments={"id": 301, "confirm": True},
                )
            )
        )
        assert res1.root.isError is not True
        assert mock_mac.call_count == 1

        res2 = await server.request_handlers[CallToolRequest](
            CallToolRequest(
                params=CallToolRequestParams(
                    name="delete_relation",
                    arguments={"id": 302, "confirm": True},
                )
            )
        )
        assert res2.root.isError is not True
        assert mock_mac.call_count == 2


@pytest.mark.asyncio
async def test_server_denied_biometric_clears_cache_and_blocks_batch():
    """A denied biometric check returns error and ensures cache remains empty."""
    config = MCPConfig(
        secret_token="test-token",
        enable_write_tools=True,
        require_biometric=True,
        biometric_ttl_seconds=300,
        _env_file=None,
    )
    server = create_server(config)

    with (
        patch("sys.platform", "darwin"),
        patch(
            "eboekhouden_mcp.biometric_guard.verify_macos",
            side_effect=BiometricVerificationDenied("User rejected Touch ID"),
        ),
        patch("eboekhouden.services.relation.RelationService.delete") as mock_delete,
    ):
        res = await server.request_handlers[CallToolRequest](
            CallToolRequest(
                params=CallToolRequestParams(
                    name="delete_relation",
                    arguments={"id": 401, "confirm": True},
                )
            )
        )
        assert res.root.isError is True
        assert "Biometric verification denied" in res.root.content[0].text
        assert mock_delete.call_count == 0
        assert get_biometric_cache_timestamp() is None
