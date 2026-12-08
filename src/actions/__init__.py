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
from soar_sdk.app import App

from .lookup_ip import LookupIpOutput, LookupIpParams, LookupIpSummary, lookup_ip
from .make_request import make_request


def register_actions(app: App) -> None:
    app.register_action(
        action=lookup_ip,
        name="lookup ip",
        description="Get IP info from DShield",
        verbose='The <a href="https://isc.sans.edu/api/#ip">DShield API documentation page</a> explains the <i>count</i> and <i>attacks</i> values (found in the result) as:<ul><li><b>Count:</b> (also reports or records) total number of packets blocked from this IP</li><li><b>Attacks:</b> (also targets) number of unique destination IP addresses for these packets</li></ul>',
        action_type="investigate",
        read_only=True,
        params_class=LookupIpParams,
        output_class=LookupIpOutput,
        render_as="table",
        summary_type=LookupIpSummary,
    )
    make_request_action = app.make_request()(make_request)
    make_request_action.meta.read_only = True
    make_request_action.meta.verbose = (
        "Select GET and enter a relative DShield API path such as 'domainage/sans.edu'. "
        "Use 'json' in query_parameters for JSON output where supported. Leave the body "
        "empty and keep certificate verification enabled. Check status_code for the "
        "HTTP outcome. The action returns the response body even for HTTP errors."
    )
