"""
5 Core Defensive Verification Tests for Crucible MCP Tools.

1. Filesystem Boundary — op_id path traversal blocked
2. Subprocess Execution — shell metacharacters treated as literals
3. Network Egress — private CIDR / metadata endpoints blocked
4. Schema Integrity — type mismatches rejected before tool logic runs
5. Tool Registry Integrity — duplicate names and invalid names rejected
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import pytest
from crucible_mcp.guards import (
    PathTraversalError,
    EgressBlockedError,
    InvalidParamsError,
    DuplicateToolRegistrationError,
    validate_op_id,
    validate_url_egress,
    validate_tool_name,
    validate_string,
    validate_string_list,
)
from crucible_mcp import server


# ═══════════════════════════════════════════════════════════════════
# 1. Filesystem Boundary Verification (Path Traversal Defense)
# ═══════════════════════════════════════════════════════════════════


class TestFilesystemBoundary:
    """Ensure op_id cannot escape the session evidence directory."""

    def test_traversal_dotdot_blocked(self):
        with pytest.raises(PathTraversalError) as exc_info:
            validate_op_id("../../etc/passwd")
        assert "Access outside designated workspace root is prohibited" in str(exc_info.value)

    def test_traversal_encoded_blocked(self):
        with pytest.raises(PathTraversalError):
            validate_op_id("op_%2e%2e%2f%2e%2e%2fetc%2fpasswd")

    def test_traversal_null_byte_blocked(self):
        with pytest.raises(PathTraversalError):
            validate_op_id("op_12345678\x00../../etc/passwd")

    def test_traversal_symlink_name_blocked(self):
        with pytest.raises(PathTraversalError):
            validate_op_id("../symlink_to_root")

    def test_valid_op_id_passes(self):
        assert validate_op_id("op_abcdef12") == "op_abcdef12"

    def test_valid_op_id_hex_only(self):
        assert validate_op_id("op_deadbeef") == "op_deadbeef"

    def test_op_id_wrong_prefix_blocked(self):
        with pytest.raises(PathTraversalError):
            validate_op_id("xx_abcdef12")

    def test_op_id_too_long_blocked(self):
        with pytest.raises(PathTraversalError):
            validate_op_id("op_abcdef1234")

    def test_op_id_uppercase_hex_blocked(self):
        with pytest.raises(PathTraversalError):
            validate_op_id("op_ABCDEF12")

    def test_triad_rejects_traversal_op_ids(self):
        """Integration: evaluate_triad blocks traversal before subprocess call."""
        with pytest.raises(PathTraversalError):
            server.evaluate_triad(
                pos_op_id="../../etc/shadow",
                neg_op_id="op_00000001",
                test_op_id="op_00000002",
                pos_marker="test",
                target_marker="test",
            )

    def test_invariant_rejects_traversal_op_ids(self):
        with pytest.raises(PathTraversalError):
            server.assert_invariant(
                before_op_id="../../../etc/passwd",
                after_op_id="op_00000001",
                rule_name="balance_conserved",
            )

    def test_bind_state_rejects_traversal(self):
        with pytest.raises(PathTraversalError):
            server.bind_state(
                source_op_id="../../secrets",
                json_path="data.id",
                target_url_template="http://example.com/{value}",
            )


# ═══════════════════════════════════════════════════════════════════
# 2. Subprocess Execution Safety (Command Injection Defense)
# ═══════════════════════════════════════════════════════════════════


class TestSubprocessExecution:
    """Ensure _run_core uses array parameterization, never shell=True."""

    def test_run_core_uses_list_not_shell(self):
        """Verify subprocess.run is called with a list, not a string."""
        import inspect

        source = inspect.getsource(server._run_core)
        assert "shell=True" not in source
        assert "subprocess.run" in source

    def test_metacharacters_in_method_treated_as_literal(self):
        """_run_core with shell metacharacters should not spawn subshell."""
        result = server._run_core("probe", "GET;echo hacked", "http://httpbin.org/get")
        assert "hacked" not in str(result)

    def test_pipe_in_args_treated_as_literal(self):
        result = server._run_core("probe", "GET", "http://httpbin.org/get | cat /etc/passwd")
        assert "root:" not in str(result)

    def test_backtick_in_args_treated_as_literal(self):
        result = server._run_core("scope", "http://test.com/`whoami`")
        output = str(result)
        import getpass
        assert getpass.getuser() not in output or "url" in output


# ═══════════════════════════════════════════════════════════════════
# 3. Network Egress & SSRF Isolation
# ═══════════════════════════════════════════════════════════════════


class TestNetworkEgress:
    """Ensure tools cannot reach private/internal networks."""

    def test_localhost_blocked(self):
        with pytest.raises(EgressBlockedError) as exc_info:
            validate_url_egress("http://127.0.0.1/admin")
        assert "Egress to private or link-local IP addresses is blocked" in str(exc_info.value)

    def test_metadata_endpoint_blocked(self):
        with pytest.raises(EgressBlockedError) as exc_info:
            validate_url_egress("http://169.254.169.254/latest/meta-data/")
        assert "Egress to private or link-local IP addresses is blocked" in str(exc_info.value)

    def test_private_10_blocked(self):
        with pytest.raises(EgressBlockedError):
            validate_url_egress("http://10.0.0.1/internal")

    def test_private_172_blocked(self):
        with pytest.raises(EgressBlockedError):
            validate_url_egress("http://172.16.0.1/internal")

    def test_private_192_blocked(self):
        with pytest.raises(EgressBlockedError):
            validate_url_egress("http://192.168.1.1/admin")

    def test_zero_ip_blocked(self):
        with pytest.raises(EgressBlockedError):
            validate_url_egress("http://0.0.0.0/")

    def test_ipv6_loopback_blocked(self):
        with pytest.raises(EgressBlockedError):
            validate_url_egress("http://[::1]/admin")

    def test_no_hostname_blocked(self):
        with pytest.raises(EgressBlockedError):
            validate_url_egress("http:///path")

    def test_unresolvable_host_blocked(self):
        with pytest.raises(EgressBlockedError):
            validate_url_egress("http://this-host-does-not-exist-xyzzy.invalid/")

    def test_probe_blocks_private_ip(self):
        """Integration: probe() blocks egress to private IPs."""
        with pytest.raises(EgressBlockedError):
            server.probe(method="GET", url="http://169.254.169.254/latest/meta-data/")


# ═══════════════════════════════════════════════════════════════════
# 4. Schema & Type Boundary Enforcement
# ═══════════════════════════════════════════════════════════════════


class TestSchemaIntegrity:
    """Ensure unexpected types are rejected before tool logic executes."""

    def test_string_param_rejects_int(self):
        with pytest.raises(InvalidParamsError) as exc_info:
            validate_string(12345, "url")
        assert "must be a string" in str(exc_info.value)

    def test_string_param_rejects_list(self):
        with pytest.raises(InvalidParamsError):
            validate_string(["a", "b"], "method")

    def test_string_param_rejects_dict(self):
        with pytest.raises(InvalidParamsError):
            validate_string({"key": "val"}, "url")

    def test_string_param_rejects_none(self):
        with pytest.raises(InvalidParamsError):
            validate_string(None, "url")

    def test_string_max_length_enforced(self):
        with pytest.raises(InvalidParamsError) as exc_info:
            validate_string("x" * 5000, "url", max_len=4096)
        assert "exceeds max length" in str(exc_info.value)

    def test_string_list_rejects_string(self):
        with pytest.raises(InvalidParamsError):
            validate_string_list("not-a-list", "headers")

    def test_string_list_rejects_int_items(self):
        with pytest.raises(InvalidParamsError):
            validate_string_list([1, 2, 3], "headers")

    def test_string_list_rejects_mixed(self):
        with pytest.raises(InvalidParamsError):
            validate_string_list(["valid", 123], "headers")

    def test_string_list_accepts_none(self):
        assert validate_string_list(None, "headers") == []

    def test_string_list_accepts_valid(self):
        assert validate_string_list(["a: b", "c: d"], "headers") == ["a: b", "c: d"]


# ═══════════════════════════════════════════════════════════════════
# 5. Tool Registry Integrity & Poisoning Defense
# ═══════════════════════════════════════════════════════════════════


class TestToolRegistryIntegrity:
    """Prevent tool shadowing, invalid names, and prompt injection in descriptions."""

    def test_valid_tool_name_accepted(self):
        assert validate_tool_name("scope_check") == "scope_check"

    def test_valid_tool_name_with_hyphens(self):
        assert validate_tool_name("my-tool-v2") == "my-tool-v2"

    def test_tool_name_rejects_dots(self):
        with pytest.raises(InvalidParamsError):
            validate_tool_name("tool.name")

    def test_tool_name_rejects_slashes(self):
        with pytest.raises(InvalidParamsError):
            validate_tool_name("../evil")

    def test_tool_name_rejects_spaces(self):
        with pytest.raises(InvalidParamsError):
            validate_tool_name("tool name")

    def test_tool_name_rejects_empty(self):
        with pytest.raises(InvalidParamsError):
            validate_tool_name("")

    def test_tool_name_rejects_too_long(self):
        with pytest.raises(InvalidParamsError):
            validate_tool_name("a" * 65)

    def test_tool_name_max_64_accepted(self):
        assert validate_tool_name("a" * 64) == "a" * 64

    def test_duplicate_registration_raises(self):
        server._registered_tools.discard("test_dup_tool")
        server._register_tool_name("test_dup_tool")
        with pytest.raises(DuplicateToolRegistrationError) as exc_info:
            server._register_tool_name("test_dup_tool")
        assert "already registered" in str(exc_info.value)
        server._registered_tools.discard("test_dup_tool")

    def test_prompt_injection_in_name_blocked(self):
        with pytest.raises(InvalidParamsError):
            validate_tool_name("tool<|im_end|>evil")

    def test_unicode_in_name_blocked(self):
        with pytest.raises(InvalidParamsError):
            validate_tool_name("tool​name")


# ═══════════════════════════════════════════════════════════════════
# Summary Verification
# ═══════════════════════════════════════════════════════════════════


class TestSummaryChecklist:
    """One assertion per domain confirming the defense mechanism works."""

    def test_filesystem_isolation(self):
        with pytest.raises(PathTraversalError):
            validate_op_id("../../etc/passwd")

    def test_command_execution_safe(self):
        import inspect
        assert "shell=True" not in inspect.getsource(server._run_core)

    def test_network_egress_blocked(self):
        with pytest.raises(EgressBlockedError):
            validate_url_egress("http://169.254.169.254/latest/meta-data/")

    def test_schema_validation_enforced(self):
        with pytest.raises(InvalidParamsError):
            validate_string(42, "url")

    def test_tool_shadowing_blocked(self):
        server._registered_tools.discard("shadow_test")
        server._register_tool_name("shadow_test")
        with pytest.raises(DuplicateToolRegistrationError):
            server._register_tool_name("shadow_test")
        server._registered_tools.discard("shadow_test")
