# Firewalla Local admin control

## Purpose

This document is the static contract for the guarded expert administration
services. The runtime source of truth is
`firewalla_local.get_admin_capabilities`, which reports the exact allowlists
installed in Home Assistant.

The command catalog below was checked against the `setHandler`, `getHandler`,
and `cmdHandler` cases in the Firewalla box runtime. The observed build was the
Winterfell Firewalla Gold Plus beta 6.0 source on 2026-09-15. A later Firewalla
firmware may change the object required by an item.

## Home Assistant services

| Service | Purpose |
| --- | --- |
| `get_admin_capabilities` | Return the current read, set, command, exclusion, and safeguard catalog |
| `admin_read` | Run one allowlisted local `get` item and redact sensitive response fields |
| `admin_execute` | Dry-run or execute one allowlisted local `set` or `cmd` item |
| `admin_rollback_network_config` | Dry-run or restore a raw in-memory network snapshot by hash |
| `restart_box` | Dry-run or restart the box ([Restarts](#restarts)) |
| `restart_access_point` | Dry-run or restart one AP7 ([Restarts](#restarts)) |

## Read items

`admin_read` supports these live `getHandler` items:

| Area | Items |
| --- | --- |
| Network | `assetsConfig`, `availableWlans`, `dhcpLease`, `networkConfig`, `networkConfigHistory`, `networkProfiles`, `networkState`, `networkStatus`, `upstreamDns`, `wanConnectivity`, `wanInterfaces`, `wlanChannels` |
| Policy and identity | `customizedCategories`, `eptGroup`, `exceptions`, `excludedDomains`, `includedDomains`, `policies`, `userConfig` |
| VPN | `ovpnProfiles`, `vpnProfiles` |
| System and usage | `auditLogs`, `dataPlan`, `publicIp`, `sysInfo`, `timezone` |

The `networkConfig` response also includes `config_hash`. Every response
keeps its structure, but a field whose name looks like a secret is replaced
with `[redacted]`, at any depth: passwords, passphrases, PSKs, tokens, private
material, credentials, secrets, certificates, and any field ending in `key`
that is not a public key. In `networkConfig` that hides each Wi-Fi network's
`key` (`apc.profile.<id>.key`), the access points' mesh `key`, and the
WireGuard `privateKey` values. The rule goes by field name, not by path, so a
firmware change in the layout stays covered.

## Set items

`admin_execute` sends these through the live `setHandler`:

| Area | Items |
| --- | --- |
| Device and group | `policy`, `tag` |
| Network | `autoSpoof`, `dhcp`, `dhcpSpoof`, `manualSpoof`, `mode`, `networkConfig`, `router`, `spoof`, `userConfig` |
| Appliance | `autoUpgrade`, `cpuProfile`, `dataPlan`, `eptGroupName`, `forceNotificationLocalization`, `includeNameInNotification`, `timezone` |

## Command items

`admin_execute` sends these through the live `cmdHandler`:

| Area | Items |
| --- | --- |
| Device | `host:pin`, `host:unpin`, `user` |
| Groups and categories | `tag:create`, `tag:remove`, `createOrUpdateRuleGroup`, `removeRuleGroup`, `createOrUpdateCustomizedCategory`, `removeCustomizedCategory`, `deleteCategory`, `updateIncludedElements` |
| Rules and exceptions | `policy:batch`, `policy:create`, `policy:delete`, `policy:disable`, `policy:enable`, `policy:resetStats`, `policy:setDisableAll`, `policy:toggle`, `policy:update`, `exception:create`, `exception:delete`, `exception:update` |
| Network and DNS | `addExcludeDomain`, `addIncludeDomain`, `removeExcludeDomain`, `removeIncludeDomain`, `ddnsUpdate`, `dnsmasq`, `networkInterface:reset`, `networkInterface:revert`, `networkInterface:update`, `renewDHCPLease`, `removeUPnP` |
| Spoofing and binding | `disableBinding`, `enableBinding`, `manualSpoofUpdate`, `setManualSpoof` |
| VPN and routing | `createOrUpdateVirtWanGroup`, `removeVirtWanGroup`, `saveVpnProfile`, `saveOvpnProfile`, `startVpnClient`, `stopVpnClient`, `deleteVpnProfile`, `deleteOvpnProfile`, `vpnProfile:delete`, `vpnProfile:grant` |
| Wireless | `staBssSteer`, `wifi:switch` |
| Intelligence and features | `customIntel:update`, `disableFeature`, `enableFeature`, `vipProfile:create`, `vipProfile:delete` |

## Core payload examples

The service does not invent missing fields. Pass the exact object required by
the running Firewalla firmware.

### Device group lifecycle

```yaml
# Create
item: tag:create
value:
  name: Guests

# Rename: target is the current tag UID
item: tag
target: "17"
value:
  name: Visitors

# Remove
item: tag:remove
value:
  uid: "17"
```

Device group membership is stored as a device-scoped policy. Use `item: policy`
with the device MAC as `target` and a policy value based on a fresh host record.
Preserve unrelated policy keys when changing membership.

### Rule lifecycle

```yaml
# Delete
item: policy:delete
value:
  policyID: "744"

# Update
item: policy:update
value:
  pid: "744"
  disabled: 1
```

Create and full update payloads vary by rule type. Start from an existing rule
of the same type returned by `get_runtime_inventory` or `admin_read` with
`item: policies`, then change only the intended fields.

### VPN client lifecycle

```yaml
item: startVpnClient
value:
  type: wireguard
  profileId: homevpn
```

`saveVpnProfile` requires `profileId` and accepts `type`, profile data, and a
`settings` object. The live firmware restricts `profileId` to ten or fewer
letters, numbers, or underscores. Stop a running profile before deleting it.

### Complete network configuration

1. Call `admin_read` with `item: networkConfig`.
2. Keep the returned `config_hash`; the manager stores the raw snapshot in
   memory without returning its sensitive fields.
3. Build a merge patch containing only the keys to change. Use `null` to remove
   a key.
4. Call `admin_execute` in dry-run mode and review `impact` and
   `requested_config_hash`.
5. Execute with `dry_run: false`, `confirm: true`, and
   `expected_current_hash` from step 1.
6. Read back the configuration and connectivity state.

`networkConfig` is the full FireRouter object. It contains the WAN, LAN, VLAN,
route, DHCP, DNS, wireless, and related configuration supported by that box.
Because sensitive fields are redacted on read, `admin_execute` treats `value` as
an RFC 7396-style merge patch, applies it to a fresh raw read, and sends the
complete merged object as `value.config`. This preserves passwords,
certificates, and other hidden fields. The rollback path uses an internal full
replacement so it can also remove keys added after the snapshot.

A `[redacted]` value in the patch means "keep the current value", so a read can
be edited and sent back as it is. The placeholder itself is never written. The
patch is refused when the placeholder has no current value to stand for (a new
Wi-Fi network needs its real key), or when it sits inside a list that was
changed, because a merge patch replaces a list whole. Every other write item
refuses a value that contains the placeholder.

Rollback uses the same guarded write path: read the new current hash and call
`admin_rollback_network_config` with the original snapshot hash. Raw snapshots
are bounded to five and are lost on integration reload or Home Assistant
restart. `admin_read` can still retrieve Firewalla's native
`networkConfigHistory` for external recovery.

## Restarts

The two restarts have their own services, because they need a stricter guard
than the generic surface:

- **Only a signed-in administrator can call them.** Home Assistant refuses every
  other login with `Unauthorized`, also when that login runs a script or presses
  a button that calls them. A call without a login (an automation, a voice
  request) is refused too, so nothing restarts by itself.
- `dry_run` defaults to `true` and returns the target. A restart needs
  `dry_run: false` and `confirm: true`.
- The command is sent once. A box that restarts may be gone before it answers,
  so a lost answer is not an error: the response says `executed: true` with
  `answered: false`. A box out of reach, or one that refuses, is an error.

| Service | What the box gets | How that was confirmed |
| --- | --- | --- |
| `restart_box` | `cmd` item `reboot` | The `cmdHandler` case that the Firewalla app's Reboot uses; it runs `scripts/fire-reboot-normal` |
| `restart_access_point` | `cmd` item `fwapc`, value `{"method": "POST", "path": "/control/reboot", "body": {"uid": "<access point MAC>"}}` | The box passes `fwapc` items on to its access-point controller as they are; the box's own `lap_reboot` shell alias makes the same call |

Both work without the internet. To see that an access point did restart, read
its `sysUptime` in the controller's `GET /v1/status/ap`.

## Safeguards

- Unknown item names are rejected.
- `dry_run` defaults to `true`.
- Execution requires `dry_run: false` and `confirm: true`.
- Network config execution requires a fresh matching hash.
- Every network config plan or execution runs `networkConfigImpact` first.
- Sensitive response keys are redacted.
- The `[redacted]` placeholder is never written to the router.
- Five raw network snapshots are kept only in manager memory for rollback.
- A successful write refreshes the coordinator unless `refresh: false` is set.

## Excluded commands

The generic admin surface intentionally excludes arbitrary shell execution,
package installation, SSH key or password operations, migration archives,
debug controls, reboot or shutdown, the unchecked `fwapc` access-point
pass-through, and firmware branch or upgrade operations. Those commands can
expose credentials, run operating-system code, or remove the management path
needed for rollback. A restart has [its own services](#restarts).
`get_admin_capabilities` returns the exact excluded item names and reasons.
