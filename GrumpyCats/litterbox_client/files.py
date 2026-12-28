"""File-management operations: upload, PID validation, delete."""

from pathlib import Path
from typing import BinaryIO, Dict, Optional, Union


class FilesMixin:
    """Upload a file (or validate / delete one)."""

    def upload_file(
        self,
        file_path: Union[str, Path, BinaryIO],
        file_name: Optional[str] = None,
        exec_timeout: Optional[int] = None,
    ) -> Dict:
        """Upload a file for analysis. Returns the server's `file_info`
        block including the canonical MD5 hash you'll feed into other
        endpoints.

        When `exec_timeout` (seconds, 0-1800) is provided, the server persists
        it in `file_info.json` and applies it automatically to subsequent
        dynamic and EDR runs for this upload unless overridden per run.
        """
        if exec_timeout is not None and (
            isinstance(exec_timeout, bool) or not 0 <= int(exec_timeout) <= 1800
        ):
            raise ValueError(f"exec_timeout must be between 0 and 1800 seconds, got {exec_timeout}")

        files = self._prepare_file_upload(file_path, file_name)
        data = {"exec_timeout": str(int(exec_timeout))} if exec_timeout is not None else None
        try:
            response = self._make_request("POST", "/upload", files=files, data=data)
            result = response.json()
            if exec_timeout is not None:
                md5 = (result.get("file_info") or {}).get("md5")
                if md5:
                    self._file_exec_timeouts[md5] = int(exec_timeout)
            return result
        finally:
            # If we opened the file ourselves (path-based), close it. For
            # caller-provided BinaryIO objects, the caller owns the handle.
            if isinstance(file_path, (str, Path)):
                files["file"][1].close()

    def validate_process(self, pid) -> Dict:
        """Validate that a PID exists and is accessible for dynamic analysis."""
        response = self._make_request("POST", f"/validate/{pid}")
        return response.json()

    def delete_file(self, file_hash: str) -> Dict:
        """Delete a file and all of its analysis results."""
        response = self._make_request("DELETE", f"/file/{file_hash}")
        return response.json()
