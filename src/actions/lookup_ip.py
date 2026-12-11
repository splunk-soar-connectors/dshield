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
import ipaddress

from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import (
    ActionOutput,
    OutputField,
    PermissiveActionOutput,
)
from soar_sdk.exceptions import ActionFailure
from soar_sdk.logging import getLogger
from soar_sdk.params import Param, Params

from ..asset import Asset
from ..helper import lookup_ip as fetch_ip

logger = getLogger()


class LookupIpParams(Params):
    ip: str = Param(
        description="IP to Lookup",
        primary=True,
        cef_types=["ip", "ipv6"],
        column_name="IP",
    )


class AlexaOutput(ActionOutput):
    domains: int | None = OutputField(cef_types=["domain"])
    firstseen: str | None = None
    hostname: str | None = OutputField(cef_types=["host name"])
    lastrank: int | None = None
    lastseen: str | None = None


class FeedOutput(ActionOutput):
    firstseen: str | None = None
    lastseen: str | None = None


class ThreatfeedsOutput(PermissiveActionOutput):
    blocklistde110: FeedOutput | None = None
    blocklistde143: FeedOutput | None = None
    blocklistde25: FeedOutput | None = None
    blocklistde443: FeedOutput | None = None
    blocklistde80: FeedOutput | None = None
    blocklistde993: FeedOutput | None = None
    blocklistdeapache: FeedOutput | None = None
    blocklistdeasterisk: FeedOutput | None = None
    blocklistdecourierimap: FeedOutput | None = None
    ciarmy: FeedOutput | None = None
    forumspam: FeedOutput | None = None
    mastodon: FeedOutput | None = None
    matsnu: FeedOutput | None = None
    miner: FeedOutput | None = None
    myip: FeedOutput | None = None
    openbl_smtp: FeedOutput | None = None
    openresolver: FeedOutput | None = None
    qrator: FeedOutput | None = None
    shodan: FeedOutput | None = None
    threatview: FeedOutput | None = None
    webiron: FeedOutput | None = None


class LookupIpOutput(ActionOutput):
    alexa: AlexaOutput | None = None
    as_: int | None = OutputField(alias="as")
    asabusecontact: str | None = OutputField(cef_types=["email"])
    ascountry: str | None = None
    asname: str | None = None
    assize: int | None = None
    attacks: int | None = None
    cloud: str | None = None
    clouddetails: str | None = None
    comment: str | None = None
    count: int | None = None
    maxdate: str | None = None
    maxrisk: int | None = None
    mindate: str | None = None
    network: str | None = None
    number: str | None = OutputField(cef_types=["ip", "ipv6"])
    threatfeeds: ThreatfeedsOutput | None = None
    updated: str | None = None


class LookupIpSummary(ActionOutput):
    count: int | None = OutputField(column_name="Count", example_values=[132])
    attacks: int | None = OutputField(column_name="Attacks", example_values=[23])
    mindate: str | None = OutputField(
        column_name="Min Date", example_values=["2020-12-19"]
    )
    maxdate: str | None = OutputField(
        column_name="Max Date", example_values=["2020-12-19"]
    )


def lookup_ip(
    params: LookupIpParams, soar: SOARClient[LookupIpSummary], asset: Asset
) -> LookupIpOutput:
    logger.progress("Running action - handle lookup id")
    try:
        ipaddress.ip_address(params.ip)
    except ValueError as exc:
        raise ActionFailure("Please specify a valid IP to lookup") from exc

    response = fetch_ip(params.ip)
    data = response.get("ip")
    if not isinstance(data, dict):
        raise ActionFailure("Response not in the expected format")
    if data.get("number") is False:
        data["number"] = params.ip

    summary = LookupIpSummary(
        attacks=data.get("attacks"),
        count=data.get("count"),
        maxdate=data.get("maxdate"),
        mindate=data.get("mindate"),
    )
    soar.set_summary(summary)
    soar.set_message(
        f"Attacks: {summary.attacks}, Count: {summary.count}, "
        f"Maxdate: {summary.maxdate}, Mindate: {summary.mindate}"
    )
    return LookupIpOutput(**data)
