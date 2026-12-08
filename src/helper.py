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
from urllib.parse import quote

import httpx2

from soar_sdk.exceptions import ActionFailure

from .consts import API_URL, DEFAULT_TIMEOUT


def request(
    url: str,
    *,
    params: dict | str | None = None,
    headers: dict[str, str] | None = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> httpx2.Response:
    """Send an unauthenticated request to the public DShield API."""
    request_headers = {"User-Agent": "Splunk SOAR DShield app"}
    if headers:
        request_headers.update(headers)

    try:
        with httpx2.Client(
            timeout=timeout,
            follow_redirects=False,
            headers=request_headers,
        ) as client:
            return client.get(url, params=params)
    except httpx2.RequestError as exc:
        raise ActionFailure(f"Error connecting to server: {exc}") from exc


def lookup_ip(ip: str) -> dict:
    url = f"{API_URL}ip/{quote(ip, safe=':')}?json"
    response = request(url)
    try:
        data = response.json()
    except ValueError as exc:
        raise ActionFailure(
            f"DShield returned invalid JSON (HTTP {response.status_code})"
        ) from exc

    if not isinstance(data, dict):
        raise ActionFailure(
            f"DShield returned a non-object JSON response (HTTP {response.status_code})"
        )
    if response.status_code != 200 or data.get("errors"):
        detail = json.dumps(data)[:500]
        raise ActionFailure(
            f"API failed, Status code: {response.status_code}, Detail: {detail}"
        )
    return data
