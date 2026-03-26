import logging
import os
import re
import resource
import shutil
import subprocess

from deerflow.sandbox.local.list_dir import list_dir
from deerflow.sandbox.sandbox import Sandbox

logger = logging.getLogger(__name__)

# Commands that could exfiltrate data, escalate privileges, or damage the host.
# Checked against each whitespace-delimited token and against pipe segments.
_DENIED_COMMANDS = frozenset({
    # Network exfiltration
    "curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "sftp",
    "scp", "rsync", "ssh",
    # Privilege escalation
    "sudo", "su", "doas", "pkexec", "chown", "chmod",
    # Environment / credential leaks
    "env", "printenv", "set",
    # System-level damage
    "reboot", "shutdown", "halt", "poweroff", "init",
    "mkfs", "fdisk", "dd", "mount", "umount",
    # Container / VM escape
    "docker", "podman", "kubectl", "nsenter", "unshare", "chroot",
    # Reverse shells / code loaders
    "nohup", "screen", "tmux", "at", "crontab",
})

# Regex that splits a command into pipe-separated segments, respecting quotes.
_PIPE_SPLIT = re.compile(r"""\|(?=(?:[^"']*["'][^"']*["'])*[^"']*$)""")

# Maximum virtual memory and max child processes for sandboxed commands.
# Default: 8 GB — adjust via DEER_FLOW_SANDBOX_MAX_MEM_GB env var.
# On a DGX Spark (128 GB) you might set this to 32 or 64.
_MAX_VMEM_GB = int(os.environ.get("DEER_FLOW_SANDBOX_MAX_MEM_GB", "8"))
_MAX_VMEM_BYTES = _MAX_VMEM_GB * 1024 * 1024 * 1024
_MAX_NPROC = 128

# Minimal environment allowlist — only variables needed for command execution.
_ENV_ALLOWLIST = frozenset({
    "PATH", "HOME", "USER", "LANG", "LC_ALL", "LC_CTYPE",
    "TERM", "SHELL", "TMPDIR", "TMP", "TEMP",
    "VIRTUAL_ENV", "PYTHONPATH", "NODE_PATH",
})


class LocalSandbox(Sandbox):
    def __init__(self, id: str):
        """
        Initialize local sandbox.

        Args:
            id: Sandbox identifier
        """
        super().__init__(id)

    @staticmethod
    def _get_shell() -> str:
        """Detect available shell executable with fallback.

        Returns the first available shell in order of preference:
        /bin/zsh → /bin/bash → /bin/sh → first `sh` found on PATH.
        Raises a RuntimeError if no suitable shell is found.
        """
        for shell in ("/bin/zsh", "/bin/bash", "/bin/sh"):
            if os.path.isfile(shell) and os.access(shell, os.X_OK):
                return shell
        shell_from_path = shutil.which("sh")
        if shell_from_path is not None:
            return shell_from_path
        raise RuntimeError("No suitable shell executable found. Tried /bin/zsh, /bin/bash, /bin/sh, and `sh` on PATH.")

    @staticmethod
    def _validate_command(command: str) -> None:
        """Reject commands that contain denied binaries or patterns.

        Raises PermissionError when a denied command is detected.
        """
        segments = _PIPE_SPLIT.split(command)
        for segment in segments:
            tokens = segment.strip().split()
            if not tokens:
                continue
            # Check the first token of each pipe segment (the actual command).
            base_cmd = os.path.basename(tokens[0])
            if base_cmd in _DENIED_COMMANDS:
                raise PermissionError(
                    f"Command '{base_cmd}' is not allowed in the local sandbox. "
                    "Use the container-based AIO sandbox for unrestricted execution."
                )
            # Also check all tokens to catch e.g. `bash -c "curl ..."` patterns
            # where the denied command appears as an argument.
            for token in tokens[1:]:
                bare = os.path.basename(token)
                if bare in _DENIED_COMMANDS:
                    logger.warning(
                        "Denied command '%s' detected as argument in: %s",
                        bare, command[:120],
                    )
                    raise PermissionError(
                        f"Command '{bare}' is not allowed in the local sandbox. "
                        "Use the container-based AIO sandbox for unrestricted execution."
                    )

    @staticmethod
    def _make_safe_env() -> dict[str, str]:
        """Build a minimal environment dict that excludes secrets and API keys."""
        return {k: v for k, v in os.environ.items() if k in _ENV_ALLOWLIST}

    @staticmethod
    def _set_resource_limits() -> None:
        """Pre-exec hook: apply resource limits to the child process."""
        try:
            resource.setrlimit(resource.RLIMIT_AS, (_MAX_VMEM_BYTES, _MAX_VMEM_BYTES))
        except (ValueError, OSError):
            pass  # Not all platforms support RLIMIT_AS
        try:
            resource.setrlimit(resource.RLIMIT_NPROC, (_MAX_NPROC, _MAX_NPROC))
        except (ValueError, OSError):
            pass

    def execute_command(self, command: str) -> str:
        self._validate_command(command)
        result = subprocess.run(
            command,
            executable=self._get_shell(),
            shell=True,
            capture_output=True,
            text=True,
            timeout=600,
            env=self._make_safe_env(),
            preexec_fn=self._set_resource_limits,
        )
        output = result.stdout
        if result.stderr:
            output += f"\nStd Error:\n{result.stderr}" if output else result.stderr
        if result.returncode != 0:
            output += f"\nExit Code: {result.returncode}"

        return output if output else "(no output)"

    def list_dir(self, path: str, max_depth=2) -> list[str]:
        return list_dir(path, max_depth)

    def read_file(self, path: str) -> str:
        with open(path, encoding="utf-8") as f:
            return f.read()

    def write_file(self, path: str, content: str, append: bool = False) -> None:
        dir_path = os.path.dirname(path)
        if dir_path:
            os.makedirs(dir_path, exist_ok=True)
        mode = "a" if append else "w"
        with open(path, mode, encoding="utf-8") as f:
            f.write(content)

    def update_file(self, path: str, content: bytes) -> None:
        dir_path = os.path.dirname(path)
        if dir_path:
            os.makedirs(dir_path, exist_ok=True)
        with open(path, "wb") as f:
            f.write(content)
