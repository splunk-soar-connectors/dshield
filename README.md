# DShield

Publisher: Splunk <br>
Connector Version: 2.0.11 <br>
Product Vendor: DShield <br>
Product Name: DShield <br>
Minimum Product Version: 7.0.0

This app implements investigative action that queries the DShield web API

### Configuration variables

This table lists the configuration variables required to operate DShield. These variables are specified when configuring a DShield asset in Splunk SOAR.

VARIABLE | REQUIRED | TYPE | DESCRIPTION
-------- | -------- | ---- | -----------
**ip** | optional | string | IP to Lookup for Test Connectivity |

### Supported Actions

[test connectivity](#action-test-connectivity) - test connectivity <br>
[lookup ip](#action-lookup-ip) - Get IP info from DShield <br>
[make request](#action-make-request) - Make an unauthenticated GET request to a DShield API endpoint.

## action: 'test connectivity'

test connectivity

Type: **test** <br>
Read only: **True**

Basic test for app.

#### Action Parameters

No parameters are required for this action

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

## action: 'lookup ip'

Get IP info from DShield

Type: **investigate** <br>
Read only: **True**

The <a href="https://isc.sans.edu/api/#ip">DShield API documentation page</a> explains the <i>count</i> and <i>attacks</i> values (found in the result) as:<ul><li><b>Count:</b> (also reports or records) total number of packets blocked from this IP</li><li><b>Attacks:</b> (also targets) number of unique destination IP addresses for these packets</li></ul>

#### Action Parameters

PARAMETER | REQUIRED | DESCRIPTION | TYPE | CONTAINS
--------- | -------- | ----------- | ---- | --------
**ip** | required | IP to Lookup | string | `ip` `ipv6` |

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
action_result.parameter.ip | string | `ip` `ipv6` | |
action_result.data.\*.alexa.domains | numeric | `domain` | |
action_result.data.\*.alexa.firstseen | string | | |
action_result.data.\*.alexa.hostname | string | `host name` | |
action_result.data.\*.alexa.lastrank | numeric | | |
action_result.data.\*.alexa.lastseen | string | | |
action_result.data.\*.as | numeric | | |
action_result.data.\*.asabusecontact | string | `email` | |
action_result.data.\*.ascountry | string | | |
action_result.data.\*.asname | string | | |
action_result.data.\*.assize | numeric | | |
action_result.data.\*.attacks | numeric | | |
action_result.data.\*.cloud | string | | |
action_result.data.\*.clouddetails | string | | |
action_result.data.\*.comment | string | | |
action_result.data.\*.count | numeric | | |
action_result.data.\*.maxdate | string | | |
action_result.data.\*.maxrisk | numeric | | |
action_result.data.\*.mindate | string | | |
action_result.data.\*.network | string | | |
action_result.data.\*.number | string | `ip` `ipv6` | |
action_result.data.\*.threatfeeds.blocklistde110.firstseen | string | | |
action_result.data.\*.threatfeeds.blocklistde110.lastseen | string | | |
action_result.data.\*.threatfeeds.blocklistde143.firstseen | string | | |
action_result.data.\*.threatfeeds.blocklistde143.lastseen | string | | |
action_result.data.\*.threatfeeds.blocklistde25.firstseen | string | | |
action_result.data.\*.threatfeeds.blocklistde25.lastseen | string | | |
action_result.data.\*.threatfeeds.blocklistde443.firstseen | string | | |
action_result.data.\*.threatfeeds.blocklistde443.lastseen | string | | |
action_result.data.\*.threatfeeds.blocklistde80.firstseen | string | | |
action_result.data.\*.threatfeeds.blocklistde80.lastseen | string | | |
action_result.data.\*.threatfeeds.blocklistde993.firstseen | string | | |
action_result.data.\*.threatfeeds.blocklistde993.lastseen | string | | |
action_result.data.\*.threatfeeds.blocklistdeapache.firstseen | string | | |
action_result.data.\*.threatfeeds.blocklistdeapache.lastseen | string | | |
action_result.data.\*.threatfeeds.blocklistdeasterisk.firstseen | string | | |
action_result.data.\*.threatfeeds.blocklistdeasterisk.lastseen | string | | |
action_result.data.\*.threatfeeds.blocklistdecourierimap.firstseen | string | | |
action_result.data.\*.threatfeeds.blocklistdecourierimap.lastseen | string | | |
action_result.data.\*.threatfeeds.ciarmy.firstseen | string | | |
action_result.data.\*.threatfeeds.ciarmy.lastseen | string | | |
action_result.data.\*.threatfeeds.forumspam.firstseen | string | | |
action_result.data.\*.threatfeeds.forumspam.lastseen | string | | |
action_result.data.\*.threatfeeds.mastodon.firstseen | string | | |
action_result.data.\*.threatfeeds.mastodon.lastseen | string | | |
action_result.data.\*.threatfeeds.matsnu.firstseen | string | | |
action_result.data.\*.threatfeeds.matsnu.lastseen | string | | |
action_result.data.\*.threatfeeds.miner.firstseen | string | | |
action_result.data.\*.threatfeeds.miner.lastseen | string | | |
action_result.data.\*.threatfeeds.myip.firstseen | string | | |
action_result.data.\*.threatfeeds.myip.lastseen | string | | |
action_result.data.\*.threatfeeds.openbl_smtp.firstseen | string | | |
action_result.data.\*.threatfeeds.openbl_smtp.lastseen | string | | |
action_result.data.\*.threatfeeds.openresolver.firstseen | string | | |
action_result.data.\*.threatfeeds.openresolver.lastseen | string | | |
action_result.data.\*.threatfeeds.qrator.firstseen | string | | |
action_result.data.\*.threatfeeds.qrator.lastseen | string | | |
action_result.data.\*.threatfeeds.shodan.firstseen | string | | |
action_result.data.\*.threatfeeds.shodan.lastseen | string | | |
action_result.data.\*.threatfeeds.threatview.firstseen | string | | |
action_result.data.\*.threatfeeds.threatview.lastseen | string | | |
action_result.data.\*.threatfeeds.webiron.firstseen | string | | |
action_result.data.\*.threatfeeds.webiron.lastseen | string | | |
action_result.data.\*.updated | string | | |
action_result.summary.count | numeric | | 132 |
action_result.summary.attacks | numeric | | 23 |
action_result.summary.mindate | string | | 2020-12-19 |
action_result.summary.maxdate | string | | 2020-12-19 |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

## action: 'make request'

Make an unauthenticated GET request to a DShield API endpoint.

Type: **generic** <br>
Read only: **True**

Select GET and enter a relative DShield API path such as 'domainage/sans.edu'. Use 'json' in query_parameters for JSON output where supported. Leave the body empty and keep certificate verification enabled. Check status_code for the HTTP outcome. The action returns the response body even for HTTP errors.

#### Action Parameters

PARAMETER | REQUIRED | DESCRIPTION | TYPE | CONTAINS
--------- | -------- | ----------- | ---- | --------
**http_method** | required | The HTTP method to use for the request. | string | |
**endpoint** | required | The endpoint to send the request to. | string | |
**headers** | optional | The headers to send with the request (JSON object). An example is {'Content-Type': 'application/json'} | string | |
**query_parameters** | optional | Parameters to append to the URL (JSON object or query string). An example is ?key=value&key2=value2 | string | |
**body** | optional | The body to send with the request (JSON object). An example is {'key': 'value', 'key2': 'value2'} | string | |
**timeout** | optional | The timeout for the request in seconds. | numeric | |
**verify_ssl** | optional | Whether to verify the SSL certificate. Default is True. | boolean | |

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
action_result.parameter.http_method | string | | |
action_result.parameter.endpoint | string | | |
action_result.parameter.headers | string | | |
action_result.parameter.query_parameters | string | | |
action_result.parameter.body | string | | |
action_result.parameter.timeout | numeric | | |
action_result.parameter.verify_ssl | boolean | | |
action_result.data.\*.status_code | numeric | | 200 404 500 |
action_result.data.\*.response_body | string | | {"key": "value"} |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

______________________________________________________________________

Auto-generated Splunk SOAR Connector documentation.

Copyright 2026 Splunk Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and limitations under the License.
