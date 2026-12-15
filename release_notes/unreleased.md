**Unreleased**

* Migrated the DShield app to the Splunk SOAR SDK. This release requires Splunk SOAR 7.0.0 or later and supports Python 3.13 and 3.15.
* Added the `make request` action for GET requests to DShield API endpoints.
* Updated the `lookup ip` output metadata to declare `maxrisk` as numeric, matching the DShield API response. Review playbook comparisons that treat it as a string.
* The `lookup ip` action returns the requested IP at `action_result.data.*.number` when DShield returns `false`. Declared optional lookup fields that DShield omits are returned as `null`. Update playbooks that check for `false` or rely on a field being absent.
* The action manifest publishes `firstseen` and `lastseen` for named threat feeds in place of the legacy `action_result.data.*.threatfeeds.*.firstseen` and `action_result.data.*.threatfeeds.*.lastseen` entries. In the playbook editor, select a named path such as `action_result.data.*.threatfeeds.forumspam.firstseen`. The action data still includes timestamps for unlisted feeds returned by DShield.
