# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
import json
import re
from urllib.parse import unquote

from soar_sdk.action_results import MakeRequestOutput
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import MakeRequestParams as SDKMakeRequestParams, Param

from ..consts import API_URL, DEFAULT_TIMEOUT
from ..helper import request


class MakeRequestParams(SDKMakeRequestParams):
    """Parameters for a GET request to a relative DShield API endpoint."""

    http_method: str = Param(
        description="HTTP method to use. DShield API requests use GET.",
        required=False,
        default="GET",
        value_list=["GET"],
    )
    endpoint: str = Param(
        description=(
            "Relative path under the DShield API, such as 'ipdetails/8.8.8.8' "
            "or 'intelfeed'. Do not include the API base URL or query string."
        ),
        required=True,
    )
    query_parameters: str | None = Param(
        description=(
            "Optional query parameters as a JSON object or query string. "
            "Use 'json' to request JSON output when supported by the endpoint."
        ),
        required=False,
    )
    body: str | None = Param(
        description="Leave empty. This action only sends GET requests.",
        required=False,
    )
    verify_ssl: bool = Param(
        description="Certificate verification is required for the public DShield API.",
        required=False,
        default=True,
    )


def _get_endpoint(value: str) -> str:
    endpoint = value.strip()
    # Validate one encoding layer and reject any escapes that would need another pass.
    decoded = unquote(endpoint)
    if (
        not decoded.strip("/")
        or decoded.lstrip().startswith("//")
        or any(delimiter in decoded for delimiter in "\\?#")
        or re.search(r"%[0-9a-fA-F]{2}", decoded)
        or any(segment in {".", ".."} for segment in decoded.split("/"))
        or any(ord(char) < 32 or ord(char) == 127 for char in decoded)
        or re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*:", decoded.lstrip())
    ):
        raise ActionFailure("Endpoint must be a relative path under the DShield API")

    return endpoint.lstrip("/")


def _get_query_params(query_parameters: str | None) -> dict | str | None:
    if not query_parameters:
        return None
    try:
        parsed = json.loads(query_parameters)
    except (json.JSONDecodeError, TypeError):
        return query_parameters.lstrip("?") or None
    if not isinstance(parsed, dict):
        raise ActionFailure("Query parameters must be a JSON object or query string")
    return parsed or None


def _get_headers(headers_json: str | None) -> dict[str, str]:
    if not headers_json:
        return {}
    try:
        headers = json.loads(headers_json)
    except json.JSONDecodeError as exc:
        raise ActionFailure("Headers must be a JSON object") from exc
    if not isinstance(headers, dict) or any(
        not isinstance(value, str) for value in headers.values()
    ):
        raise ActionFailure("Headers must be a JSON object with string values")
    return headers


def make_request(params: MakeRequestParams) -> MakeRequestOutput:
    """Make an unauthenticated GET request to a DShield API endpoint."""
    # SDK 10 logs parameter validation failures without adding a failed result.
    if params.http_method.strip().upper() != "GET":
        raise ActionFailure("Only GET requests are supported")
    if not params.verify_ssl:
        raise ActionFailure("DShield API requests require certificate verification")
    if params.body:
        raise ActionFailure("GET requests cannot include a body")

    endpoint = _get_endpoint(params.endpoint)
    query_params = _get_query_params(params.query_parameters)
    headers = _get_headers(params.headers)
    timeout = params.timeout if params.timeout is not None else DEFAULT_TIMEOUT
    url = f"{API_URL}{endpoint}"

    response = request(
        url,
        params=query_params,
        headers=headers,
        timeout=timeout,
    )
    return MakeRequestOutput(
        status_code=response.status_code,
        response_body=response.text,
    )
