"""firejail/cgroups/chroot/wsl wrapper for safe command execution."""
import asyncio
import logging
import os
import signal
import sys
import time
from pathlib import Path
from typing import Dict, Optional, Any

logger = logging.getLogger(__name__)


class ProcessController:
    def __init__(self, config, wsl_adapter=None, sudo_handler=None, session_manager=None):
        self._config = config
        self._sandbox_user = config.paths.sandbox_user
        self._firejail_profile = config.paths.firejail_profile
        self._max_ram_mb = config.sandbox.max_ram_mb
        self._max_cpu_percent = config.sandbox.max_cpu_percent
        self._default_timeout = config.sandbox.command_timeout
        self._wsl = wsl_adapter
        self._sudo = sudo_handler
        self._session = session_manager
        # Live subprocess registry: {session_id: set[asyncio.subprocess.Process]}.
        # Lets emergency_stop actually terminate running work, which the old
        # PID-only path could not (PIDs were never recorded).
        self._active: Dict[str, set] = {}

    def _register(self, session_id: str, process) -> None:
        self._active.setdefault(session_id, set()).add(process)

    def _unregister(self, session_id: str, process) -> None:
        procs = self._active.get(session_id)
        if procs:
            procs.discard(process)
            if not procs:
                self._active.pop(session_id, None)

    async def _record_pid(self, session_id: str, pid: int, command: str) -> None:
        """Persist a running PID so get_running_pids() reflects reality."""
        if self._session and isinstance(pid, int) and pid > 0:
            try:
                await self._session.record_process(session_id, pid, command)
            except Exception as e:
                logger.debug(f"[{session_id}] record_process failed: {e}")

    async def _remove_pid(self, session_id: str, pid: int) -> None:
        if self._session and isinstance(pid, int) and pid > 0:
            try:
                await self._session.remove_process(session_id, pid)
            except Exception as e:
                logger.debug(f"[{session_id}] remove_process failed: {e}")

    async def terminate_session(self, session_id: str) -> int:
        """Terminate every live subprocess tracked for a session.

        Returns the number of processes signalled. Works cross-platform:
        terminates the tracked asyncio subprocess (the outer wsl.exe process on
        Windows), which, combined with the WSL ``timeout`` wrapper, stops the
        session's work.
        """
        procs = list(self._active.get(session_id, set()))
        count = 0
        for process in procs:
            try:
                if process.returncode is None:
                    process.terminate()
                    count += 1
                    try:
                        await asyncio.wait_for(process.wait(), timeout=3)
                    except asyncio.TimeoutError:
                        try:
                            process.kill()
                        except (ProcessLookupError, OSError):
                            pass
            except (ProcessLookupError, OSError) as e:
                logger.debug(f"[{session_id}] terminate failed for pid: {e}")
            finally:
                self._unregister(session_id, process)
                await self._remove_pid(session_id, getattr(process, "pid", -1))
        logger.warning(f"[{session_id}] terminate_session signalled {count} process(es)")
        return count

    async def run(
        self,
        command: str,
        session_id: str,
        timeout: Optional[int] = None,
        sandbox_level: str = "firejail",
        max_ram_mb: Optional[int] = None,
        working_dir: Optional[str] = None,
        env_vars: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """
        Execute a command with sandboxing and resource limits.

        Args:
            command: The command to execute
            session_id: Session ID for tracking
            timeout: Command timeout in seconds (default from config)
            sandbox_level: "none", "firejail", "cgroups", or "chroot"
            max_ram_mb: Max RAM in MB (default from config)
            working_dir: Working directory for the command
            env_vars: Additional environment variables

        Returns:
            Dict with stdout, stderr, returncode, duration_ms, pid
        """
        timeout = timeout or self._default_timeout
        max_ram_mb = max_ram_mb or self._max_ram_mb

        # ── WSL routing: on Windows with WSL active, route Linux commands into WSL ──
        if self._wsl and self._wsl.is_active() and sandbox_level != "wsl":
            # Check if command likely needs elevation (sudo)
            from core.sudo_handler import SudoHandler
            if SudoHandler.needs_sudo(command) and self._sudo:
                logger.info(f"[{session_id}] Command needs sudo — routing through WSL as root")
                return await self._sudo.run_elevated_wsl(
                    command=command,
                    session_id=session_id,
                    timeout=timeout,
                    distro_name=self._wsl._cfg.distro_name,
                    working_dir=working_dir,
                )
            logger.info(f"[{session_id}] Routing command through WSL")

            async def _reg(p):
                self._register(session_id, p)
                await self._record_pid(session_id, p.pid, command)

            async def _unreg(p):
                self._unregister(session_id, p)
                await self._remove_pid(session_id, p.pid)

            return await self._wsl.run(
                command=command,
                session_id=session_id,
                timeout=timeout,
                working_dir=working_dir,
                env_vars=env_vars,
                register=_reg,
                unregister=_unreg,
            )

        # ── Windows guard (C4): sandboxed execution requires WSL on Windows ──
        # Historically this path fell through to a literal `firejail ...`
        # command, which does not exist on Windows and failed every tool.
        if sys.platform == "win32" and sandbox_level in ("firejail", "cgroups", "chroot"):
            msg = (
                "Sandboxed execution requires WSL on Windows, but WSL is not active "
                "(set wsl.enabled: true and install a distro, or run on Linux). "
                "Refusing to run unsandboxed."
            )
            logger.error(f"[{session_id}] {msg}")
            return {
                "stdout": "",
                "stderr": msg,
                "returncode": -1,
                "duration_ms": 0,
                "pid": -1,
                "command": command,
                "sandbox_level": sandbox_level,
                "error": "wsl_required",
            }

        # Build the wrapped command based on sandbox level
        wrapped_cmd = self._wrap_command(command, sandbox_level, max_ram_mb)

        logger.info(f"[{session_id}] Executing: {wrapped_cmd[:200]}...")

        start_time = time.monotonic()

        try:
            # Create subprocess
            env = os.environ.copy()
            if env_vars:
                env.update(env_vars)

            process = await asyncio.create_subprocess_shell(
                wrapped_cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=working_dir,
                env=env,
                preexec_fn=self._preexec_fn if sandbox_level == "cgroups" else None,
            )

            # Record PID for session tracking (C2): both in the live registry
            # (so terminate_session can kill it) and the DB (so get_running_pids
            # is accurate).
            pid = process.pid
            self._register(session_id, process)
            await self._record_pid(session_id, pid, command)

            # Wait for completion with timeout
            try:
                stdout, stderr = await asyncio.wait_for(
                    process.communicate(),
                    timeout=timeout,
                )
                duration_ms = int((time.monotonic() - start_time) * 1000)
                self._unregister(session_id, process)
                await self._remove_pid(session_id, pid)

                result = {
                    "stdout": stdout.decode("utf-8", errors="replace"),
                    "stderr": stderr.decode("utf-8", errors="replace"),
                    "returncode": process.returncode,
                    "duration_ms": duration_ms,
                    "pid": pid,
                    "command": command,
                    "sandbox_level": sandbox_level,
                }
                # Detect sudo password prompt on native Linux and retry with elevation
                if sys.platform != "win32" and self._sudo:
                    from core.sudo_handler import SudoHandler
                    if SudoHandler.is_sudo_password_prompt(result.get("stderr", ""), result.get("stdout", "")):
                        logger.warning(f"[{session_id}] Native Linux: sudo password prompt detected — retrying with elevation")
                        return await self._handle_sudo_retry(command, session_id, timeout, result, working_dir)
                return result

            except asyncio.TimeoutError:
                # Kill the process on timeout
                try:
                    process.send_signal(signal.SIGTERM)
                    await asyncio.sleep(2)
                    if process.returncode is None:
                        process.kill()
                        await process.wait()
                except ProcessLookupError:
                    pass

                duration_ms = int((time.monotonic() - start_time) * 1000)
                self._unregister(session_id, process)
                await self._remove_pid(session_id, pid)
                logger.warning(f"[{session_id}] Command timed out after {timeout}s")

                return {
                    "stdout": "",
                    "stderr": f"Command timed out after {timeout} seconds",
                    "returncode": -1,
                    "duration_ms": duration_ms,
                    "pid": pid,
                    "command": command,
                    "sandbox_level": sandbox_level,
                    "timeout": True,
                }

        except Exception as e:
            duration_ms = int((time.monotonic() - start_time) * 1000)
            logger.error(f"[{session_id}] Command execution failed: {e}")
            return {
                "stdout": "",
                "stderr": str(e),
                "returncode": -1,
                "duration_ms": duration_ms,
                "pid": -1,
                "command": command,
                "sandbox_level": sandbox_level,
                "error": str(e),
            }

    async def _handle_sudo_retry(
        self,
        command: str,
        session_id: str,
        timeout: int,
        result: Dict[str, Any],
        working_dir: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Detect sudo password prompt in result and retry with elevation if available."""
        if not self._sudo:
            return result
        from core.sudo_handler import SudoHandler
        if not SudoHandler.is_sudo_password_prompt(result.get("stderr", ""), result.get("stdout", "")):
            return result
        logger.warning(f"[{session_id}] Detected sudo password prompt — attempting elevation retry")
        if self._wsl and self._wsl.is_active():
            return await self._sudo.run_elevated_wsl(
                command=command,
                session_id=session_id,
                timeout=timeout,
                distro_name=self._wsl._cfg.distro_name,
                working_dir=working_dir,
            )
        return await self._sudo.run_with_password_linux(
            command=command,
            session_id=session_id,
            timeout=timeout,
            working_dir=working_dir,
        )

    def _wrap_command(self, command: str, sandbox_level: str, max_ram_mb: int) -> str:
        """Wrap command with sandboxing."""
        if sandbox_level == "none":
            return command

        elif sandbox_level == "firejail":
            profile = self._firejail_profile
            if not Path(profile).exists():
                logger.warning(f"Firejail profile not found: {profile}, using default")
                profile = "default"

            return (
                f"firejail --profile={profile} "
                f"--rlimit-as={max_ram_mb * 1024 * 1024} "
                f"--private-tmp "
                f"--netfilter "
                f"--nosound "
                f"--novideo "
                f"--quiet "
                f"-- {command}"
            )

        elif sandbox_level == "cgroups":
            # Use systemd-run or cgexec for cgroup-based limits
            return (
                f"systemd-run --scope --property=MemoryMax={max_ram_mb}M "
                f"--property=CPUQuota={self._max_cpu_percent}% "
                f"--collect --quiet -- {command}"
            )

        elif sandbox_level == "chroot":
            chroot_dir = getattr(self._config.paths, "chroot_dir", None) or "/var/chroot/pentest"
            return f"chroot {chroot_dir} /bin/sh -c '{command}'"

        else:
            logger.warning(f"Unknown sandbox level: {sandbox_level}, using none")
            return command

    def _preexec_fn(self):
        """Function to run in child process before exec (for cgroups)."""
        import resource
        # Set memory limit
        resource.setrlimit(resource.RLIMIT_AS, (self._max_ram_mb * 1024 * 1024, resource.RLIM_INFINITY))
        # Set CPU time limit (5 minutes)
        resource.setrlimit(resource.RLIMIT_CPU, (300, 300))
        # Set max file size (100MB)
        resource.setrlimit(resource.RLIMIT_FSIZE, (104857600, resource.RLIM_INFINITY))

    async def kill_session_processes(self, session_id: str, pids: list):
        """Kill all processes associated with a session."""
        for pid in pids:
            try:
                os.kill(pid, signal.SIGTERM)
                await asyncio.sleep(1)
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            except ProcessLookupError:
                pass
            except PermissionError:
                logger.warning(f"Permission denied killing PID {pid}")
