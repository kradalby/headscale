<!-- Generated from the matrix in tscompat by `go generate ./tscompat`; do not edit. -->

# Tailscale compatibility

!!! note "Generated page"

    This page is generated from the matrix in `tscompat`, the same one
    the import of a Tailscale tailnet checks it against. Edit the matrix, not
    this page.

Each row is a Tailscale feature and what this version of Headscale does with it.

- **Status**: supported, partial (with the limits in the note), silent
  (accepted, with no effect), unsupported, or not-applicable (only makes sense
  on Tailscale's service).
- **Import**: what moving a tailnet that uses the feature does with it: carried
  over, by-hand (Headscale has it; the admin sets it), lost, or blocks (the
  import refuses to run until the tailnet stops using it).

## Policy

| Feature                             | Tailscale                                                  | Headscale                                 | Status      | Import  | Note                                                                                                                         |
| ----------------------------------- | ---------------------------------------------------------- | ----------------------------------------- | ----------- | ------- | ---------------------------------------------------------------------------------------------------------------------------- |
| Grants                              | `grants`                                                   | `grants`                                  | supported   | carried |                                                                                                                              |
| ACLs                                | `acls`                                                     | `acls`                                    | supported   | carried |                                                                                                                              |
| ACL users and ports (legacy fields) | `acls[].users, acls[].ports`                               |                                           | unsupported | blocks  | Rename users to src and ports to dst.                                                                                        |
| Application capabilities            | `grants[].app`                                             | `grants[].app`                            | supported   | carried |                                                                                                                              |
| Peer relays                         | `grants[].app["tailscale.com/cap/relay"]`                  | `grants[].app["tailscale.com/cap/relay"]` | supported   | carried |                                                                                                                              |
| Via (route filtering)               | `grants[].via`                                             | `grants[].via`                            | supported   | carried |                                                                                                                              |
| Posture conditions on rules         | `acls[].srcPosture, grants[].srcPosture, ssh[].srcPosture` |                                           | unsupported | blocks  | Remove srcPosture; the rule then applies to every device of its src.                                                         |
| Device posture                      | `postures`                                                 |                                           | unsupported | blocks  | Remove postures and every srcPosture.                                                                                        |
| IP sets                             | `ipsets`                                                   |                                           | unsupported | blocks  | Write the addresses of each IP set into hosts or into the rules.                                                             |
| Groups                              | `groups`                                                   | `groups`                                  | supported   | carried |                                                                                                                              |
| Hosts                               | `hosts`                                                    | `hosts`                                   | supported   | carried |                                                                                                                              |
| Tag owners                          | `tagOwners`                                                | `tagOwners`                               | supported   | carried |                                                                                                                              |
| Auto approvers for subnet routes    | `autoApprovers.routes`                                     | `autoApprovers.routes`                    | supported   | carried |                                                                                                                              |
| Auto approvers for exit nodes       | `autoApprovers.exitNode`                                   | `autoApprovers.exitNode`                  | supported   | carried |                                                                                                                              |
| Auto approvers for services         | `autoApprovers.services`                                   |                                           | unsupported | blocks  | Remove it: Headscale has no Tailscale Services.                                                                              |
| ACL tests                           | `tests`                                                    | `tests`                                   | supported   | carried |                                                                                                                              |
| ACL tests with allow (legacy field) | `tests[].allow`                                            |                                           | unsupported | blocks  | Rename allow to accept.                                                                                                      |
| Posture attributes in tests         | `tests[].srcPostureAttrs, sshTests[].srcPostureAttrs`      |                                           | unsupported | blocks  | Remove srcPostureAttrs from the tests.                                                                                       |
| SSH tests                           | `sshTests`                                                 | `sshTests`                                | supported   | carried |                                                                                                                              |
| DERP map                            | `derpMap`                                                  | `derpMap`                                 | partial     | carried | Region IDs must be 900 to 999 and hosts outside tailscale.com; Headscale does not check that the DERP servers are reachable. |
| Disable IPv4 for the tailnet        | `disableIPv4`                                              | `nodeAttrs "disable-ipv4"`                | unsupported | blocks  | Remove it; a nodeAttrs entry with the attr "disable-ipv4" for "\*" does the same.                                            |
| One CGNAT route                     | `OneCGNATRoute`                                            |                                           | unsupported | blocks  | Remove it.                                                                                                                   |
| Randomize client port               | `randomizeClientPort`                                      | `randomizeClientPort`                     | supported   | carried |                                                                                                                              |

## Policy: Tailscale SSH

| Feature                                 | Tailscale                                                     | Headscale                                 | Status      | Import  | Note                                                                                                                               |
| --------------------------------------- | ------------------------------------------------------------- | ----------------------------------------- | ----------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| Tailscale SSH rules                     | `ssh`                                                         | `ssh`                                     | supported   | carried |                                                                                                                                    |
| SSH check mode                          | `ssh[].action "check", ssh[].checkPeriod`                     | `ssh[].action "check", ssh[].checkPeriod` | supported   | carried |                                                                                                                                    |
| SSH session recording                   | `ssh[].recorder`                                              |                                           | unsupported | blocks  | Remove recorder: Headscale cannot record SSH sessions.                                                                             |
| SSH session recording enforced          | `ssh[].enforceRecorder`                                       |                                           | unsupported | blocks  | Remove enforceRecorder: Headscale cannot record SSH sessions.                                                                      |
| SSH from tagged devices to user devices | `ssh[] with a tag in src and a user or autogroup:self in dst` |                                           | unsupported | blocks  | Tailscale accepts the rule but gives it no effect; Headscale refuses it. Remove the tags from src. Only the policy check finds it. |

## Policy: selectors

| Feature                                | Tailscale                                                                 | Headscale                   | Status      | Import  | Note                                                                                                      |
| -------------------------------------- | ------------------------------------------------------------------------- | --------------------------- | ----------- | ------- | --------------------------------------------------------------------------------------------------------- |
| autogroup:member                       | `autogroup:member`                                                        | `autogroup:member`          | supported   | carried |                                                                                                           |
| autogroup:tagged                       | `autogroup:tagged`                                                        | `autogroup:tagged`          | supported   | carried |                                                                                                           |
| autogroup:self                         | `autogroup:self`                                                          | `autogroup:self`            | supported   | carried |                                                                                                           |
| autogroup:internet                     | `autogroup:internet`                                                      | `autogroup:internet`        | supported   | carried |                                                                                                           |
| autogroup:danger-all                   | `autogroup:danger-all`                                                    | `autogroup:danger-all`      | supported   | carried |                                                                                                           |
| autogroup:nonroot                      | `autogroup:nonroot`                                                       | `autogroup:nonroot`         | supported   | carried |                                                                                                           |
| Role autogroups                        | `autogroup:admin, owner, it-admin, network-admin, billing-admin, auditor` |                             | unsupported | blocks  | Headscale has no roles: name the users or a group instead.                                                |
| autogroup:shared                       | `autogroup:shared`                                                        |                             | unsupported | blocks  | Headscale cannot share devices with other tailnets: remove it.                                            |
| Autogroups as auto approvers           | `autoApprovers with autogroup:member or autogroup:tagged`                 |                             | unsupported | blocks  | Name the users, groups or tags that may approve instead. Unverified that Tailscale takes autogroups here. |
| Tailscale Services (svc:)              | `svc:`                                                                    |                             | unsupported | blocks  | Headscale has no Tailscale Services: name the hosting devices instead.                                    |
| IP set references (ipset:)             | `ipset:`                                                                  |                             | unsupported | blocks  | Name the addresses, or a host, instead of the IP set.                                                     |
| Hosts written as host:name             | `host:`                                                                   |                             | unsupported | blocks  | Drop the host: prefix and write the bare host name. Unverified that Tailscale takes the prefix.           |
| All users of a domain (user:\*@domain) | `user:*@domain`                                                           | `user:*@domain`             | partial     | carried | Headscale does not check that the domain belongs to the tailnet.                                          |
| GitHub and passkey users               | `user@github, user@passkey`                                               | `user@github, user@passkey` | partial     | carried | Loads, but matches only a Headscale user of that exact name or email; map such users when importing.      |

## Policy: node attributes

| Feature            | Tailscale                                         | Headscale                                        | Status      | Import  | Note                                                                                                                  |
| ------------------ | ------------------------------------------------- | ------------------------------------------------ | ----------- | ------- | --------------------------------------------------------------------------------------------------------------------- |
| Node attributes    | `nodeAttrs`                                       | `nodeAttrs`                                      | supported   | carried |                                                                                                                       |
| App connectors     | `nodeAttrs[].app["tailscale.com/app-connectors"]` |                                                  | unsupported | blocks  | Remove the app entries; route the domains' addresses through a subnet router.                                         |
| IP pools           | `nodeAttrs[].ipPool`                              |                                                  | unsupported | blocks  | Remove ipPool: Headscale's IP allocator cannot take pools. [#2912](https://github.com/juanfont/headscale/issues/2912) |
| Funnel             | `nodeAttrs[].attr "funnel"`                       |                                                  | unsupported | blocks  | Remove the funnel attr: Headscale does not run Funnel. [#2527](https://github.com/juanfont/headscale/issues/2527)     |
| Mullvad exit nodes | `nodeAttrs[].attr "mullvad"`                      |                                                  | silent      | lost    | The attr loads but Headscale offers no Mullvad exit nodes.                                                            |
| NextDNS            | `nodeAttrs[].attr "nextdns:…"`                    | `nodeAttrs[].attr "nextdns:…"`                   | supported   | carried |                                                                                                                       |
| Taildrive          | `nodeAttrs[].attr "drive:share", "drive:access"`  | `nodeAttrs[].attr "drive:share", "drive:access"` | supported   | carried |                                                                                                                       |

## Devices

| Feature                               | Tailscale                                              | Headscale                              | Status      | Import  | Note                                                                                                        |
| ------------------------------------- | ------------------------------------------------------ | -------------------------------------- | ----------- | ------- | ----------------------------------------------------------------------------------------------------------- |
| Tagged devices                        | `device tags`                                          | `node tags`                            | supported   | carried | A tagged device that logs in again interactively loses its tags; enrol it with a tagged auth key.           |
| Key expiry disabled                   | `device keyExpiryDisabled`                             | `node key expiry disabled`             | supported   | carried |                                                                                                             |
| Devices waiting for approval          | `device authorized`                                    | `node approval (node.device_approval)` | supported   | carried |                                                                                                             |
| Ephemeral devices                     | `device isEphemeral`                                   | `ephemeral nodes`                      | supported   | lost    | Headscale deletes an ephemeral node that is not connected; enrol it again with an ephemeral auth key.       |
| Subnet routes                         | `device enabledRoutes`                                 | `node approved routes`                 | supported   | carried |                                                                                                             |
| Exit nodes                            | `device enabledRoutes 0.0.0.0/0, ::/0`                 | `node approved routes 0.0.0.0/0, ::/0` | supported   | carried |                                                                                                             |
| Highly available subnet routers       | `one route enabled on several devices`                 | `route failover`                       | partial     | carried | Headscale fails over between the routers; it does not route by region.                                      |
| Tailscale SSH server                  | `device sshEnabled`                                    | `ssh policy`                           | supported   | carried |                                                                                                             |
| Custom posture attributes             | `device posture attributes other than node:* and ip:*` |                                        | unsupported | lost    | Headscale stores no posture attributes.                                                                     |
| Devices shared in from other tailnets | `device isExternal`                                    |                                        | unsupported | lost    | Headscale has one tailnet and no sharing: the device stays in its own tailnet.                              |
| Sharing devices out to other tailnets | `/device/{id}/device-invites`                          |                                        | unsupported | lost    | Headscale has no sharing. The snapshot does not list device invites.                                        |
| Tailnet Lock                          | `tailnet lock`                                         |                                        | unsupported | blocks  | Disable Tailnet Lock before moving. The snapshot cannot tell whether it is on: every device has a lock key. |

## Users

| Feature                                  | Tailscale                                                                 | Headscale             | Status      | Import  | Note                                                                                                                                              |
| ---------------------------------------- | ------------------------------------------------------------------------- | --------------------- | ----------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| Users                                    | `users`                                                                   | `users`               | partial     | carried | Users come over by name and email; an OIDC login finds its user by issuer and subject, which Tailscale does not give, so it is not bound to them. |
| GitHub and passkey logins                | `user loginName user@github, user@passkey`                                | `OIDC or local users` | partial     | by-hand | Headscale logs users in with OIDC or auth keys; decide how each such user logs in after the move.                                                 |
| User roles                               | `user role owner, admin, it-admin, network-admin, billing-admin, auditor` |                       | unsupported | lost    | Headscale has no roles: every user is a member.                                                                                                   |
| Users shared in from other tailnets      | `user type shared`                                                        |                       | unsupported | lost    | Headscale has no sharing.                                                                                                                         |
| Suspended or unapproved users            | `user status suspended, needs-approval, over-billing-limit`               |                       | unsupported | lost    | Headscale has no user status: the user comes over active, or remove it first.                                                                     |
| User invites                             | `/tailnet/-/user-invites`                                                 |                       | unsupported | lost    | Headscale has no invites: open invites are not carried.                                                                                           |
| Groups synced from the identity provider | `SCIM user and group provisioning`                                        |                       | unsupported | lost    | Headscale cannot use OIDC groups in the policy. The snapshot does not show synced groups.                                                         |

## DNS

| Feature                              | Tailscale                                 | Headscale                        | Status      | Import  | Note                                                                                                                    |
| ------------------------------------ | ----------------------------------------- | -------------------------------- | ----------- | ------- | ----------------------------------------------------------------------------------------------------------------------- |
| MagicDNS                             | `dns preferences magicDNS`                | `dns.magic_dns, dns.base_domain` | supported   | by-hand |                                                                                                                         |
| Tailnet DNS name                     | `*.ts.net`                                | `dns.base_domain`                | partial     | lost    | Headscale cannot serve ts.net: every MagicDNS name changes to the base domain, and HTTPS certificates are issued again. |
| Global nameservers                   | `dns nameservers`                         | `dns.nameservers.global`         | supported   | by-hand |                                                                                                                         |
| NextDNS                              | `dns nameserver https://dns.nextdns.io/…` | `dns.nameservers.global`         | supported   | by-hand |                                                                                                                         |
| Override local DNS                   | `dns preferences overrideLocalDNS`        | `dns.override_local_dns`         | supported   | by-hand |                                                                                                                         |
| Nameservers used with an exit node   | `dns nameservers[].useWithExitNode`       |                                  | unsupported | lost    | Headscale has no such setting; a node using an exit node resolves through it.                                           |
| Split DNS                            | `dns splitDns`                            | `dns.nameservers.split`          | supported   | by-hand |                                                                                                                         |
| Split DNS domain without nameservers | `dns splitDns with an empty list`         | `dns.nameservers.split`          | partial     | by-hand | Unverified: Headscale was not checked to keep a domain with no nameservers.                                             |
| Search domains                       | `dns searchPaths`                         | `dns.search_domains`             | supported   | by-hand |                                                                                                                         |

## Settings

| Feature                                  | Tailscale                                | Headscale                  | Status         | Import  | Note                                                                                        |
| ---------------------------------------- | ---------------------------------------- | -------------------------- | -------------- | ------- | ------------------------------------------------------------------------------------------- |
| Policy managed outside the admin console | `aclsExternallyManagedOn`                | `policy.mode: file`        | partial        | by-hand | Headscale reads the policy from a file instead; there is no link to the source.             |
| Device approval                          | `devicesApprovalOn`                      | `node.device_approval`     | supported      | by-hand |                                                                                             |
| Client auto-updates by default           | `devicesAutoUpdatesOn`                   | `auto_update.enabled`      | supported      | by-hand |                                                                                             |
| Key expiry                               | `devicesKeyDurationDays`                 | `node.expiry`              | supported      | by-hand |                                                                                             |
| HTTPS certificates                       | `httpsEnabled`                           | `dns.certificates.enabled` | partial        | by-hand | Needs a public base domain and a DNS-01 provider; ts.net certificates do not carry over.    |
| User approval                            | `usersApprovalOn`                        |                            | unsupported    | lost    | Headscale has no user approval: every user that can log in is in.                           |
| Joining other tailnets                   | `usersRoleAllowedToJoinExternalTailnets` |                            | not-applicable | lost    | Headscale has one tailnet.                                                                  |
| Network flow logs                        | `networkFlowLoggingOn`                   |                            | unsupported    | lost    | Headscale collects no flow logs. [#1687](https://github.com/juanfont/headscale/issues/1687) |
| Regional routing                         | `regionalRoutingOn`                      |                            | unsupported    | lost    | Headscale fails over between subnet routers; it does not route by region.                   |
| Route selection                          | `routeSelection`                         | `route failover`           | partial        | lost    | Headscale has only active-passive-failover.                                                 |
| Posture identity collection              | `postureIdentityCollectionOn`            |                            | unsupported    | lost    | Headscale collects no device identity.                                                      |
| Admin console session timeout            | `adminConsoleSessionTimeoutMinutes`      |                            | not-applicable | lost    | Headscale has no admin console. Not reported.                                               |

## Keys

| Feature                              | Tailscale                  | Headscale       | Status      | Import  | Note                                                                             |
| ------------------------------------ | -------------------------- | --------------- | ----------- | ------- | -------------------------------------------------------------------------------- |
| Auth keys                            | `keys keyType "auth"`      | `pre-auth keys` | supported   | by-hand | Make new keys and give them to whatever enrols devices.                          |
| API access tokens                    | `keys keyType "api"`       | `API keys`      | partial     | by-hand | Headscale API keys reach the whole API; they are not scoped to one user.         |
| OAuth clients                        | `keys keyType "client"`    | `OAuth clients` | supported   | by-hand | Make new clients and give their secrets to the tools that use them.              |
| OAuth scopes Headscale does not know | `keys scopes`              |                 | unsupported | lost    | Headscale has no API behind these scopes; a client made again goes without them. |
| Workload identity federation         | `keys keyType "federated"` |                 | unsupported | lost    | Headscale has no federated identities: use an OAuth client.                      |

## Integrations

| Feature              | Tailscale                          | Headscale | Status         | Import | Note                                                                                     |
| -------------------- | ---------------------------------- | --------- | -------------- | ------ | ---------------------------------------------------------------------------------------- |
| Webhooks             | `/tailnet/-/webhooks`              |           | unsupported    | lost   | Headscale sends no webhooks.                                                             |
| Log streaming        | `/tailnet/-/logging/{type}/stream` |           | unsupported    | lost   | Headscale streams no audit or flow logs.                                                 |
| Posture integrations | `/tailnet/-/posture/integrations`  |           | unsupported    | lost   | Headscale reads no device posture from MDM or EDR providers.                             |
| Tailscale Services   | `/tailnet/-/services`              |           | unsupported    | lost   | Headscale has no Tailscale Services: reach the hosting devices directly.                 |
| Contacts             | `/tailnet/-/contacts`              |           | not-applicable | lost   | Headscale sends no mail to the admin. Every tailnet has contacts, so it is not reported. |
