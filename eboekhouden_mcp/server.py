"""MCP server for the e-Boekhouden Dutch accounting API."""

from __future__ import annotations

import asyncio
import json
import logging
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import CallToolResult, TextContent, Tool, ToolAnnotations
from pydantic import SecretStr, ValidationError

from eboekhouden import EBoekhoudenClient, EBoekhoudenConfig
from eboekhouden.exceptions import EBoekhoudenError
from eboekhouden_mcp.biometric_guard import (
    BiometricHardwareUnavailable,
    BiometricVerificationDenied,
    format_write_prompt,
    verify_user_presence,
)
from eboekhouden_mcp.config import (
    MCPConfig,
    migrate_macos_keychain_acl,
    set_keyring_secret,
)
from eboekhouden_mcp.tools import (
    ARCHIVE_TOOL_NAME,
    DESTRUCTIVE_TOOL_NAMES,
    WEB_SESSION_TOOL_NAMES,
    WRITE_TOOL_NAMES,
    ToolRegistry,
    register_all_tools,
)

logger = logging.getLogger(__name__)

SERVER_INSTRUCTIONS = (
    "This server accesses live e-Boekhouden accounting data. Read-only tools are "
    "enabled by default. Never infer or expose credentials. Treat tool output as "
    "sensitive financial data. Before any write, delete, or archive action, explain "
    "the exact change and obtain explicit user confirmation. Prefer bounded searches "
    "and verify identifiers before actions."
)

WRITE_CONFIRMATION_FIELD = "confirm"


def _error_result(payload: dict) -> CallToolResult:
    return CallToolResult(
        content=[
            TextContent(
                type="text",
                text=json.dumps(payload, default=str, ensure_ascii=False),
            )
        ],
        isError=True,
    )


class EBoekhoudenMCPServer:
    """MCP server wrapping the e-Boekhouden SDK."""

    def __init__(self, config: MCPConfig) -> None:
        self.config = config
        self.registry = ToolRegistry()
        self._client: EBoekhoudenClient | None = None
        self._biometric_lock: asyncio.Lock | None = None

        # Register all tools
        register_all_tools(self.registry)

        # Wire up web session client if enabled
        has_web_creds = bool(self.config.web_username and self.config.web_password)
        if self.config.enable_web_session and (
            self.config.web_session_token or has_web_creds
        ):
            from eboekhouden_mcp.web_session.client import WebSessionClient

            web_client = WebSessionClient(
                auth_token=(
                    self.config.web_session_token.get_secret_value()
                    if self.config.web_session_token
                    else None
                ),
                base_url=self.config.web_session_base_url,
                username=self.config.web_username,
                password=(
                    self.config.web_password.get_secret_value()
                    if self.config.web_password
                    else None
                ),
                totp_secret=(
                    self.config.web_totp_secret.get_secret_value()
                    if self.config.web_totp_secret
                    else None
                ),
                keyring_service_name=self.config.keyring_service_name,
                persist_to_keyring=has_web_creds,
                proxy=self.config.web_proxy,
                auto_whitelist_on_ip_challenge=self.config.auto_whitelist_ip,
                imap_server=self.config.imap_server,
                imap_username=self.config.imap_username,
                imap_password=(
                    self.config.imap_password.get_secret_value()
                    if self.config.imap_password
                    else None
                ),
                cookies=(
                    self.config.web_session_cookies.get_secret_value()
                    if self.config.web_session_cookies
                    else None
                ),
            )
            for tool_name in WEB_SESSION_TOOL_NAMES:
                registered_tool = self.registry.get(tool_name)
                if registered_tool is not None and hasattr(
                    registered_tool, "set_client"
                ):
                    registered_tool.set_client(web_client)
            get_invoice_tool = self.registry.get("get_invoice")
            if get_invoice_tool is not None and hasattr(get_invoice_tool, "set_client"):
                get_invoice_tool.set_client(web_client)

        # Create SDK config
        self._sdk_config = EBoekhoudenConfig(
            secret_token=SecretStr(config.secret_token.get_secret_value()),
            api_url=config.api_url,
            source=config.source,
        )

    @property
    def biometric_lock(self) -> asyncio.Lock:
        """Return the asyncio.Lock guarding concurrent biometric verification prompts."""
        if self._biometric_lock is None:
            self._biometric_lock = asyncio.Lock()
        return self._biometric_lock

    def tool_is_enabled(self, name: str) -> bool:
        """Return whether an operator enabled the requested capability."""
        if name in WEB_SESSION_TOOL_NAMES:
            if not self.config.enable_web_session:
                return False
            if name in WRITE_TOOL_NAMES and not self.config.enable_write_tools:
                return False
            return True
        if name == ARCHIVE_TOOL_NAME:
            return self.config.enable_write_tools and self.config.enable_archive_tool
        if name in WRITE_TOOL_NAMES:
            return self.config.enable_write_tools
        return True

    @asynccontextmanager
    async def get_client(self) -> AsyncIterator[EBoekhoudenClient]:
        """Get an authenticated e-Boekhouden client."""
        if self._client is None:
            self._client = EBoekhoudenClient(
                secret_token=self._sdk_config.secret_token.get_secret_value(),
                api_url=self._sdk_config.api_url,
                source=self._sdk_config.source,
            )

        try:
            yield self._client
        except Exception:
            # On error, close and reset client
            if self._client is not None:
                self._client.close()
                self._client = None
            raise

    def close(self) -> None:
        """Close the client connection."""
        if self._client is not None:
            self._client.close()
            self._client = None


def create_server(config: MCPConfig | None = None) -> Server:
    """Create and configure the MCP server.

    Args:
        config: Optional configuration. If not provided, loads from environment.

    Returns:
        Configured MCP server instance
    """
    if config is None:
        config = MCPConfig()

    mcp_server = EBoekhoudenMCPServer(config)

    @asynccontextmanager
    async def lifespan(_: Server) -> AsyncIterator[None]:
        try:
            yield None
        finally:
            mcp_server.close()

    server = Server(
        config.server_name,
        version=config.server_version,
        instructions=SERVER_INSTRUCTIONS,
        lifespan=lifespan,
    )

    @server.list_tools()
    async def list_tools() -> list[Tool]:
        """List all available tools."""
        tools = []
        for tool in mcp_server.registry.list_tools():
            if not mcp_server.tool_is_enabled(tool.name):
                continue
            is_write = tool.name in WRITE_TOOL_NAMES
            input_schema = tool.get_schema()
            if is_write:
                input_schema.setdefault("properties", {})[WRITE_CONFIRMATION_FIELD] = {
                    "type": "boolean",
                    "description": (
                        "Set to true only after the user explicitly confirms this exact "
                        "write action and its identifiers and values."
                    ),
                }
                required = input_schema.setdefault("required", [])
                if WRITE_CONFIRMATION_FIELD not in required:
                    required.append(WRITE_CONFIRMATION_FIELD)
            tools.append(
                Tool(
                    name=tool.name,
                    description=tool.description,
                    inputSchema=input_schema,
                    annotations=ToolAnnotations(
                        readOnlyHint=not is_write,
                        destructiveHint=tool.name in DESTRUCTIVE_TOOL_NAMES,
                        idempotentHint=not is_write,
                        openWorldHint=True,
                    ),
                )
            )
        return tools

    @server.call_tool()
    async def call_tool(
        name: str, arguments: dict
    ) -> list[TextContent] | CallToolResult:
        """Execute a tool by name."""
        tool = mcp_server.registry.get(name)
        if tool is None:
            return _error_result({"error": f"Unknown tool: {name}"})

        if not mcp_server.tool_is_enabled(name):
            if name in WEB_SESSION_TOOL_NAMES:
                setting = "EBOEKHOUDEN_MCP_ENABLE_WEB_SESSION"
            elif name == ARCHIVE_TOOL_NAME:
                setting = "EBOEKHOUDEN_MCP_ENABLE_ARCHIVE_TOOL"
            else:
                setting = "EBOEKHOUDEN_MCP_ENABLE_WRITE_TOOLS"
            return _error_result(
                {
                    "error": "Tool disabled by server policy",
                    "hint": f"The operator must explicitly set {setting}=true.",
                }
            )

        execution_arguments = dict(arguments or {})
        if name in WRITE_TOOL_NAMES:
            confirmed = (
                execution_arguments.get(WRITE_CONFIRMATION_FIELD) is True
                or execution_arguments.get("confirm_write") is True
            )
            if not confirmed:
                return _error_result(
                    {
                        "error": "Explicit write confirmation required",
                        "hint": (
                            "Confirm the exact action, identifiers, and values with "
                            "the user, then call again with confirm=true."
                        ),
                    }
                )
            execution_arguments.pop(WRITE_CONFIRMATION_FIELD, None)
            execution_arguments.pop("confirm_write", None)

            if mcp_server.config.require_biometric:
                prompt = format_write_prompt(name, execution_arguments)
                try:
                    async with mcp_server.biometric_lock:
                        await asyncio.to_thread(
                            verify_user_presence,
                            prompt,
                            ttl_seconds=mcp_server.config.biometric_ttl_seconds,
                        )
                except (
                    BiometricVerificationDenied,
                    BiometricHardwareUnavailable,
                ) as exc:
                    return _error_result(
                        {
                            "error": "Biometric verification denied",
                            "reason": str(exc),
                            "tool": name,
                        }
                    )

        try:
            validated = tool.input_schema.model_validate(execution_arguments)
            execution_arguments = validated.model_dump(exclude_none=True)
        except ValidationError as exc:
            details = [
                {
                    "field": ".".join(str(part) for part in error["loc"]),
                    "message": error["msg"],
                    "type": error["type"],
                }
                for error in exc.errors(include_input=False)
            ]
            return _error_result(
                {
                    "error": "Invalid tool arguments",
                    "details": details,
                }
            )

        try:
            async with mcp_server.get_client() as client:
                result = await tool.execute(client, execution_arguments)
                return [
                    TextContent(
                        type="text",
                        text=json.dumps(result, default=str, ensure_ascii=False),
                    )
                ]
        except EBoekhoudenError as e:
            return _error_result(
                {
                    "error": str(e),
                    "code": getattr(e, "code", None),
                    "details": getattr(e, "details", None),
                }
            )
        except Exception as e:
            from eboekhouden_mcp.web_session.client import WebSessionError

            if isinstance(e, WebSessionError) or (
                name in WEB_SESSION_TOOL_NAMES and isinstance(e, ValueError)
            ):
                payload = {
                    "error": str(e),
                    "code": getattr(e, "code", "WEB_SESSION_ERROR"),
                }
                if hasattr(e, "verification_code") and e.verification_code:
                    payload["verification_code"] = e.verification_code
                if hasattr(e, "verification_url") and e.verification_url:
                    payload["verification_url"] = e.verification_url
                if hasattr(e, "details") and e.details:
                    payload["details"] = e.details
                return _error_result(payload)
            logger.exception("Unexpected error executing tool %s", name)
            return _error_result(
                {
                    "error": "Unexpected server error",
                    "hint": "Check the MCP client logs for details.",
                }
            )

    return server


async def run_server(config: MCPConfig | None = None) -> None:
    """Run the MCP server with stdio transport."""
    server = create_server(config)

    async with stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            server.create_initialization_options(),
        )


def main() -> None:
    """Entry point for the MCP server."""
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="validate configuration without connecting to e-Boekhouden",
    )
    parser.add_argument(
        "--test-biometric",
        action="store_true",
        help="test native OS biometric verification prompt",
    )
    parser.add_argument(
        "--fix-keychain-acl",
        action="store_true",
        help="migrate macOS Keychain items to non-prompting ACL so password popups are eliminated",
    )
    parser.add_argument(
        "--set-secret-token",
        metavar="TOKEN",
        help="store secret_token in OS keyring with trusted ACL",
    )
    parser.add_argument(
        "--set-web-token",
        metavar="TOKEN",
        help="store web_session_token in OS keyring with trusted ACL",
    )
    parser.add_argument(
        "--set-web-credentials",
        nargs=2,
        metavar=("USERNAME", "PASSWORD"),
        help="store web_username and web_password in OS keyring for automatic web session login",
    )
    parser.add_argument(
        "--set-web-totp",
        metavar="BASE32_SECRET",
        help="store optional web_totp_secret in OS keyring for 2FA TOTP generation",
    )
    parser.add_argument(
        "--refresh-web-token",
        action="store_true",
        help="authenticate with stored web_username/web_password and save a fresh web_session_token in keyring",
    )
    parser.add_argument(
        "--whitelist-ip",
        metavar="CODE_OR_URL",
        help="authorize the current IP address using the verification code or approval URL sent by email",
    )
    parser.add_argument(
        "--auto-whitelist-ip",
        action="store_true",
        help="poll email for e-Boekhouden IP verification approval and authorize the current IP address automatically",
    )
    parser.add_argument(
        "--set-imap-credentials",
        nargs=3,
        metavar=("SERVER", "USERNAME", "PASSWORD"),
        help="store IMAP server, username, and password in OS keyring for autonomous IP whitelisting",
    )
    parser.add_argument("--version", action="version", version="%(prog)s 0.2.0")
    args = parser.parse_args()

    if args.set_secret_token:
        set_keyring_secret("eboekhouden_mcp", "secret_token", args.set_secret_token)
        print("Stored secret_token in keyring.")
        return

    if args.set_web_token:
        set_keyring_secret("eboekhouden_mcp", "web_session_token", args.set_web_token)
        print("Stored web_session_token in keyring.")
        return

    if args.set_web_credentials:
        username_val, password_val = args.set_web_credentials
        set_keyring_secret("eboekhouden_mcp", "web_username", username_val)
        set_keyring_secret("eboekhouden_mcp", "web_password", password_val)
        print("Stored web_username and web_password in keyring.")
        return

    if args.set_web_totp:
        set_keyring_secret("eboekhouden_mcp", "web_totp_secret", args.set_web_totp)
        print("Stored web_totp_secret in keyring.")
        return

    if args.refresh_web_token:
        from eboekhouden_mcp.web_session.tools import (
            _lookup_live_web_cookies,
            _lookup_live_web_credentials,
        )
        from eboekhouden_mcp.web_session.client import WebSessionClient

        user, pwd, totp = _lookup_live_web_credentials()
        if not user or not pwd:
            print(
                "Error: web_username and web_password are not set in keyring or environment.",
                file=sys.stderr,
            )
            raise SystemExit(2)
        cookies_raw = _lookup_live_web_cookies()
        web_client = WebSessionClient(
            username=user,
            password=pwd,
            totp_secret=totp or None,
            persist_to_keyring=True,
            cookies=cookies_raw or None,
        )
        try:
            web_client.login(persist_to_keyring=True)
            print("Authenticated and stored fresh web_session_token in keyring.")
            return
        except Exception as exc:
            print(f"Web session login failed: {exc}", file=sys.stderr)
            raise SystemExit(1) from None

    if args.set_imap_credentials:
        srv_val, user_val, pass_val = args.set_imap_credentials
        set_keyring_secret("eboekhouden_mcp", "imap_server", srv_val)
        set_keyring_secret("eboekhouden_mcp", "imap_username", user_val)
        set_keyring_secret("eboekhouden_mcp", "imap_password", pass_val)
        print("Stored IMAP credentials in keyring (service 'eboekhouden_mcp').")
        return

    if args.whitelist_ip:
        from eboekhouden_mcp.web_session.tools import (
            _lookup_live_web_cookies,
            _lookup_live_web_credentials,
        )
        from eboekhouden_mcp.web_session.client import WebSessionClient

        user, pwd, totp = _lookup_live_web_credentials()
        cookies_raw = _lookup_live_web_cookies()
        web_client = WebSessionClient(
            username=user or None,
            password=pwd or None,
            totp_secret=totp or None,
            persist_to_keyring=bool(user and pwd),
            cookies=cookies_raw or None,
        )
        try:
            res = web_client.whitelist_ip(args.whitelist_ip)
            print(f"IP whitelist successful: {res.get('message', res.get('status'))}")
            if res.get("auto_login"):
                print("Fresh web session token saved to keyring.")
            return
        except Exception as exc:
            print(f"IP whitelist failed: {exc}", file=sys.stderr)
            raise SystemExit(1) from None

    if args.auto_whitelist_ip:
        from eboekhouden_mcp.web_session.tools import (
            _lookup_live_web_cookies,
            _lookup_live_web_credentials,
        )
        from eboekhouden_mcp.web_session.client import WebSessionClient
        from eboekhouden_mcp.web_session.email_whitelist import poll_for_whitelist_code

        print("Polling email for e-Boekhouden IP verification authorization...")
        code = poll_for_whitelist_code(timeout_seconds=35.0)
        if not code:
            print(
                "Error: No e-Boekhouden IP verification email found within timeout.",
                file=sys.stderr,
            )
            raise SystemExit(1)
        print(f"Found verification link/code: {code}. Submitting IP whitelist...")
        user, pwd, totp = _lookup_live_web_credentials()
        cookies_raw = _lookup_live_web_cookies()
        web_client = WebSessionClient(
            username=user or None,
            password=pwd or None,
            totp_secret=totp or None,
            persist_to_keyring=bool(user and pwd),
            cookies=cookies_raw or None,
        )
        try:
            res = web_client.whitelist_ip(code)
            print(f"IP whitelist successful: {res.get('message', res.get('status'))}")
            if res.get("auto_login"):
                print("Fresh web session token saved to keyring.")
            return
        except Exception as exc:
            print(f"IP whitelist failed: {exc}", file=sys.stderr)
            raise SystemExit(1) from None

    if args.fix_keychain_acl:
        migrated = migrate_macos_keychain_acl("eboekhouden_mcp")
        print(f"Migrated Keychain ACL for: {', '.join(migrated) or 'none'}")
        return

    if args.test_biometric:
        prompt = "e-Boekhouden MCP: Biometric Verification Test"
        try:
            verify_user_presence(prompt)
            print("Biometric verification succeeded.")
            return
        except BiometricVerificationDenied as exc:
            print(f"Biometric verification denied: {exc}", file=sys.stderr)
            raise SystemExit(1) from None
        except BiometricHardwareUnavailable as exc:
            print(f"Biometric hardware unavailable: {exc}", file=sys.stderr)
            raise SystemExit(2) from None
        except Exception as exc:
            print(f"Biometric verification error: {exc}", file=sys.stderr)
            raise SystemExit(3) from None

    try:
        config = MCPConfig()
    except ValidationError as exc:
        fields = ", ".join(
            ".".join(str(part) for part in error["loc"]) or "configuration"
            for error in exc.errors(include_url=False, include_input=False)
        )
        print(f"Invalid e-Boekhouden MCP configuration: {fields}", file=sys.stderr)
        print(
            "Set EBOEKHOUDEN_MCP_SECRET_TOKEN and review README.md.",
            file=sys.stderr,
        )
        raise SystemExit(2) from None

    if args.check_config:
        mode = "write-enabled" if config.enable_write_tools else "read-only"
        print(f"Configuration valid ({mode}; credentials redacted).")
        return

    logging.basicConfig(level=getattr(logging, config.log_level), stream=sys.stderr)
    asyncio.run(run_server(config))


if __name__ == "__main__":
    main()
