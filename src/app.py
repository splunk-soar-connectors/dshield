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

from .actions import register_actions
from .asset import Asset
from .connectivity import test_connectivity

app = App(
    name="DShield",
    app_type="reputation",
    logo="logo_dshield.svg",
    logo_dark="logo_dshield_dark.svg",
    product_vendor="DShield",
    product_name="DShield",
    publisher="Splunk",
    appid="efc1ac17-c75c-4c24-8233-161e68e8e7f4",
    fips_compliant=True,
    asset_cls=Asset,
)

app.test_connectivity()(test_connectivity)
register_actions(app)

if __name__ == "__main__":
    app.cli()
