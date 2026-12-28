"""Run static / dynamic / HolyGrail analyses.

Static + dynamic both go through `analyze_file`; BYOVD analyses use the
dedicated `/holygrail` endpoint. `upload_and_analyze_driver` is a
convenience wrapper for the typical "upload .sys then run HolyGrail"
flow.
"""

from pathlib import Path
from typing import BinaryIO, Dict, List, Optional, Union

from .exceptions import LitterBoxAPIError, LitterBoxError


class AnalysisMixin:
    # Default execution window headroom (seconds) added on top of exec_timeout
    # when sizing the synchronous HTTP timeout for dynamic runs (covers RedEdr
    # startup + multi-PID scanner passes).
    _DEFAULT_DYNAMIC_EXEC_WINDOW = 60
    _DYNAMIC_HTTP_OVERHEAD = 240

    def analyze_file(
        self,
        target: str,
        analysis_type: str,
        cmd_args: Optional[List[str]] = None,
        wait_for_completion: bool = True,
        verify_file: bool = False,
        exec_timeout: Optional[int] = None,
    ) -> Dict:
        """Run analysis on a file or PID. `target` is either a file MD5
        or a numeric PID (dynamic only)."""
        self._validate_analysis_type(analysis_type, ["static", "dynamic"])

        if exec_timeout is not None and (isinstance(exec_timeout, bool) or not 0 <= int(exec_timeout) <= 1800):
            raise ValueError(f"exec_timeout must be between 0 and 1800 seconds, got {exec_timeout}")

        # Pre-validate the PID for dynamic-on-pid analysis so the caller
        # gets a clean ValueError rather than a server-side 404.
        if analysis_type == "dynamic" and target.isdigit():
            try:
                self.validate_process(target)
            except LitterBoxAPIError as e:
                if e.status_code == 404:
                    raise LitterBoxError(f"Process with PID {target} not found or not accessible")
                raise
        elif analysis_type == "static" and target.isdigit():
            raise ValueError("Cannot perform static analysis on PID")

        # Optional file existence check before the (potentially expensive) analysis.
        if not target.isdigit() and verify_file:
            try:
                self.get_file_info(target)
            except LitterBoxAPIError as e:
                if e.status_code == 404:
                    raise LitterBoxError(f"File {target} not found or not yet available")

        params = {"wait": "1" if wait_for_completion else "0"}
        data = self._validate_command_args(cmd_args)
        if exec_timeout is not None and analysis_type == "dynamic":
            data["exec_timeout"] = int(exec_timeout)

        req_kwargs = {"params": params, "json": data}
        if analysis_type == "dynamic":
            upload_timeout = self._file_exec_timeouts.get(target)
            effective_window = (
                int(exec_timeout)
                if exec_timeout is not None
                else (upload_timeout if upload_timeout is not None else self._DEFAULT_DYNAMIC_EXEC_WINDOW)
            )
            req_kwargs["timeout"] = max(self.timeout, effective_window + self._DYNAMIC_HTTP_OVERHEAD)

        response = self._make_request(
            "POST", f"/analyze/{analysis_type}/{target}",
            **req_kwargs,
        )

        result = response.json()
        if result.get("status") == "early_termination":
            self.logger.warning(f"Analysis terminated early: {result.get('error')}")
        elif result.get("status") == "error":
            self.logger.error(f"Analysis failed: {result.get('error')}")
        return result

    def analyze_holygrail(self, file_hash: str, wait_for_completion: bool = True) -> Dict:
        """Run HolyGrail BYOVD analysis on a kernel driver."""
        params = {"hash": file_hash}
        if wait_for_completion:
            params["wait"] = "1"
        response = self._make_request("GET", "/holygrail", params=params)
        return response.json()

    def upload_and_analyze_driver(
        self,
        file_path: Union[str, Path, BinaryIO],
        file_name: Optional[str] = None,
        run_holygrail: bool = True,
    ) -> Dict:
        """Upload a kernel driver and (by default) immediately run HolyGrail."""
        upload_result = self.upload_file(file_path, file_name)
        file_hash = upload_result["file_info"]["md5"]

        results = {"upload": upload_result, "holygrail": None}

        if run_holygrail:
            try:
                results["holygrail"] = self.analyze_holygrail(file_hash)
            except LitterBoxError as e:
                self.logger.error(f"HolyGrail analysis failed: {e}")
                results["holygrail"] = {"error": str(e)}

        return results
