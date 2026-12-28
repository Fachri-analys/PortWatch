# PortWatch — development/test container.
#
# IMPORTANT, READ BEFORE USING: this container runs on Linux. PortWatch's
# actual security checks (registry reads, Windows Event Log, WMI,
# CM_Locate_DevNodeW, PowerShell cmdlets) only exist on Windows — none of
# that functionality is available inside this container. This image exists
# ONLY to give contributors a consistent environment to run the test suite
# (which exercises the documented mock/fallback paths) and to lint the
# code, matching exactly what the "test-linux" GitHub Actions job runs.
# It does NOT let you run a real PortWatch assessment against a Windows
# host from inside Linux. For an actual assessment, run PortWatch natively
# on Windows 10/11 (see README.md) — there is no container shortcut here.

FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
# pywin32/WMI are marked Windows-only in requirements.txt (sys_platform ==
# "win32") and are correctly skipped by pip on this Linux base image.
RUN pip install --no-cache-dir -r requirements.txt pyflakes

COPY . .

# Runs the full suite by default; override the command to get a shell
# ("docker run -it portwatch bash") or to run a single file.
CMD ["python", "-m", "pytest", "tests/", "-v"]
