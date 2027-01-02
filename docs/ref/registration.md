# Registration methods

Headscale supports multiple ways to register a node. The preferred registration method depends on the identity of a node
and your use case.

## Identity model

Tailscale's identity model distinguishes between personal and tagged nodes:

- A personal node (or user-owned node) is owned by a human and typically refers to end-user devices such as laptops,
  workstations or mobile phones. End-user devices are managed by a single user.
- A tagged node (or service-based node or non-human node) provides services to the network. Common examples include web-
  and database servers. Those nodes are typically managed by a team of users. Some additional restrictions apply for
  tagged nodes, e.g. a tagged node is not allowed to [Tailscale SSH](https://tailscale.com/docs/features/tailscale-ssh)
  into a personal node.

Headscale implements Tailscale's identity model and distinguishes between personal and tagged nodes where a personal
node is owned by a Headscale user and a tagged node is owned by a tag. Tagged devices are grouped under the special user
`tagged-devices`.

## Registration methods

There are two main ways to register new nodes, [web authentication](#web-authentication) and [registration with an auth
key](#auth-key). Both methods can be used to register personal and tagged nodes.

### Web authentication

Web authentication is the default method to register a new node. It's interactive, where the client initiates the
registration and the Headscale administrator needs to approve the new node before it is allowed to join the network. A
node can be approved with:

- Headscale CLI (described in this documentation)
- [Headscale API](api.md)
- Or delegated to an identity provider via [OpenID Connect](oidc.md)

Web authentication relies on the presence of a Headscale user. Use the `headscale users` command to create a new
user[^1]:

```console
headscale users create <USER>
```

=== "Personal devices"

    Run `tailscale up` to login your personal device:

    ```console
    tailscale up --login-server <YOUR_HEADSCALE_URL>
    ```

    Usually, a browser window with further instructions is opened. This page explains how to complete the registration
    on your Headscale server and it also prints the Auth ID required to approve the node:

    ```console
    headscale auth register <AUTH_ID> <USER>
    ```

    Congrations, the registration of your personal node is complete and it should be listed as "online" in the output of
    `headscale nodes list`. The `OWNER` column displays `<USER>` as the owner of the node.

=== "Tagged devices"

    Your Headscale user needs to be authorized to register tagged devices. This authorization is specified in the
    [`tagOwners`](https://tailscale.com/docs/reference/syntax/policy-file#tag-owners) section of the
    [policy](policy.md). A simple example looks like this:

    ```json title="The user alice can register nodes tagged with tag:server"
    {
      "tagOwners": {
        "tag:server": ["alice@"]
      },
      // more rules
    }
    ```

    Run `tailscale up` and provide at least one tag to login a tagged device:

    ```console
    tailscale up --login-server <YOUR_HEADSCALE_URL> --advertise-tags tag:<TAG>
    ```

    Usually, a browser window with further instructions is opened. This page explains how to complete the registration
    on your Headscale server and it also prints the Auth ID required to approve the node:

    ```console
    headscale auth register <AUTH_ID> <USER>
    ```

    Headscale checks that `<USER>` is allowed to register a node with the specified tag(s) and then transfers ownership
    of the new node to the special user `tagged-devices`. The registration of a tagged node is complete and it should be
    listed as "online" in the output of `headscale nodes list`. The `OWNER` column displays the tags that own the
    node.

### Auth key

Registration with an auth key (or pre authenticated key) is a non-interactive way to register a new node. The Headscale
administrator creates an auth key upfront and this auth key can then be used to register a node non-interactively. Its
best suited for automation.

An unexpired node can restart with its unchanged node key, regardless of the auth key it presents, including a previously
used, expired, revoked, deleted or different key. This wakes the existing identity without changing ownership, tags or expiry.
Changing those fields requires fresh authorized reauthentication with a new node key. A node's ephemeral lifetime is
fixed when it is created; reauthentication does not change it. An expired node, including an admin-expired tagged node,
requires fresh authorization and cannot use the unchanged-key wake path.
A logout whose node key a reauthentication replaced, or that no node holds any more, changes nothing and is answered with
the key expired (`NodeKeyExpired`); it starts no registration and spends no auth key. A non-streaming map request from a
replaced node key is rejected with HTTP 404 instead of modifying the newer registration.

=== "Personal devices"

    A personal node is always assigned to a Headscale user. Use the `headscale users` command to create a new user[^1]:

    ```console
    headscale users create <USER>
    ```

    Create a new auth key for your user, either by user name or user id (see `headscale users list`):

    ```console
    headscale auth keys create <USER>
    ```

    The above prints an auth key with the default settings (can be used once and is valid for one hour). Use this auth
    key to register a node non-interactively:

    ```console
    tailscale up --login-server <YOUR_HEADSCALE_URL> --auth-key <YOUR_AUTH_KEY>
    ```

    Congrations, the registration of your personal node is complete and it should be listed as "online" in the output of
    `headscale nodes list`. The `OWNER` column displays `<USER>` as the owner of the node.

=== "Tagged devices"

    Create a new auth key owned by at least one tag, as a comma separated list:

    ```console
    headscale auth keys create tag:<TAG>
    ```

    The above prints an auth key with the default settings (can be used once and is valid for one hour). Use this auth
    key to register a node non-interactively. You don't need to provide the `--advertise-tags` parameter as the tags are
    automatically read from the auth key. If you do provide it, name all tags of the key, or only tags that each are
    owned by a tag of the key in [`tagOwners`](https://tailscale.com/docs/reference/syntax/policy-file#tag-owners). Any
    other choice is rejected, also a part of the key's tags:

    ```console
    tailscale up --login-server <YOUR_HEADSCALE_URL> --auth-key <YOUR_AUTH_KEY>
    ```

    The registration of a tagged node is complete and it should be listed as "online" in the output of
    `headscale nodes list`. The `OWNER` column displays the tags that own the node.

## Log in again on the same device

A device can hold several nodes, one for each `tailscale` profile that logged in on it. A new login on the device takes
over an existing node instead of adding one if the user of the login:

- was the last to log that node in, or
- owns every tag of that node in [`tagOwners`](https://tailscale.com/docs/reference/syntax/policy-file#tag-owners). A tag
  that owns a tag does not count.

If several nodes qualify, the login takes the oldest one, also when that is a node of the user and a younger one is a
tagged node the user could take over: the tagged node then stays tagged. If none qualifies, the login adds a new node
and leaves the others alone.
The node keeps its ID, its addresses and whether it is ephemeral: a node that joined with an ephemeral auth key is still
deleted when it goes offline, whoever takes it over. It then belongs to the user, or to the tags of the auth key or
`--advertise-tags`. Tags an administrator set before the login are gone, also when the login uses the auth key the node
joined with.

The login also sets when the node key expires, whatever time the node had before. While key expiry is turned off for the
node it gets no time. A login that gives the node tags, from the auth key or `--advertise-tags`, turns key expiry off. A
login that gives a tagged node back to a user leaves key expiry as it is: turn it on if the node should expire.

An administrator who turns key expiry off for an expired node of a user also completes the login that its client waits
on, if the client replaces the expired node key with it: the client is let in, and nobody has to open the link. This is a
login of that user as any other. It takes over the node that the rules above name, which can be another node of the
machine: key expiry is then still turned off for the node the administrator chose, and nothing else of that one changes.
The node that is taken over gets the tags the login asks for with `--advertise-tags`. If the user may not give each of
them, only key expiry is turned off, and the client is told which tags are refused.

The login never adds a node and approves no device. If it fails, key expiry stays off and a person can still open the
link. For a tagged node the login still needs a person.

A client can also ask for other tags without a login, with `tailscale set --advertise-tags`. If the user may give each of
them, the node takes them at once. If not, the node key expires. The policy then no longer finds the device by its user:
rules for the user, for groups, `autogroup:member` and `autogroup:self` do not apply to it, also when an administrator
turns its key expiry off. Only rules for `*` or for its address do. This ends when the client asks for no tags or for tags
the user may give, when the user logs the device in again, or when an administrator sets its tags. A policy that allows
the tags later does not end it. Tailscale does the same.

!!! note "The owner of a tag can turn key expiry off for their own devices"

    A user who owns a tag in `tagOwners` can log a device in with that tag and then again without it. Key expiry is then
    off and stays off, also after later logins, so [`node.expiry`](configuration-options.md#node.expiry) no longer applies
    to that device. Tailscale does the same. To turn key expiry on again, set an expiry as an administrator:

    ```console
    headscale nodes set <NODE> --expiry 90d
    ```

    Later logins then follow `node.expiry` again, until the user repeats the two logins.

The user of a login with an auth key is the user the key belongs to, or the user who made a tagged key:

- A tagged key made with `headscale auth keys create tag:<TAG>` has no user. It takes over only a node that another such
  key made.
- A key made by an [OAuth client](api.md) always adds a new node.
- After its user is deleted, a tagged key always adds a new node. A key whose user was deleted before Headscale recorded
  this cannot be told from one that has no user, and counts as such: revoke it if it should not take over nodes.

A client that restarts and kept its state is not a new login. It stays the node it was, even if it sends an auth key that
is used, expired, revoked or deleted.

## Device approval

With device approval a new device registers but waits until an administrator approves it. It is off by default. Turn it
on in the configuration and restart Headscale:

```yaml title="config.yaml"
node:
  device_approval: true
```

A device that waits is registered and connected to Headscale, but it is not part of the tailnet: it has no peers, no
peer sees it, its MagicDNS name does not resolve, it gets no DNS configuration or certificate, it serves no routes and the embedded DERP server refuses it when
`derp.server.verify_clients` is on. On the device, `tailscale status` reports that
it is not yet approved; it starts to work as soon as it is approved, without a new login.
[Auto approvers](routes.md#automatically-approve-routes-of-a-subnet-router) approve the routes it announces while it waits, as they are announced; they are served
once it is approved.
`tailscale up` prints a link to `<server_url>/admin`. Headscale shows approval instructions there when `node.device_approval`
is enabled. When the setting is disabled, `/admin` returns `404`, even for a manually unapproved device.

What happens to a new device depends on how it registers:

| Registration method                                | New device                                        |
| -------------------------------------------------- | ------------------------------------------------- |
| [Web authentication](#web-authentication)          | Approved: `headscale auth register` is the review |
| [OpenID Connect](oidc.md)                          | Waits                                             |
| [Auth key](#auth-key)                              | Waits                                             |
| [Auth key](#auth-key) created with `--preapproved` | Approved                                          |

List the devices that wait, approve one, or take an approval back:

```console
headscale nodes list --filter approved=false
headscale nodes approve <NODE>
headscale nodes unapprove <NODE>
```

Create a pre-approved key for devices that must join unattended. The flag is accepted whether device approval is on or
off; existing keys are not pre-approved.

```console
headscale auth keys create <OWNER> --preapproved
```

Approval belongs to the device, not to the node: approving or unapproving any node of a device changes every node the
device holds, and a later login on the device, whichever node it takes over or adds, keeps the decision the device has. Two
logins approve a device again: `headscale auth register`, and a new login with a pre-approved key. Revoke the key
before you unapprove a device that holds one. The decision is stored with the nodes of the device; a device whose
nodes are all deleted is a new device when it comes back.

Devices registered before the upgrade, or while device approval was off, are approved. Turning the option on or off
changes no existing device, so a device that was unapproved stays unapproved. Key expiry is separate and still applies.

[^1]: [Ensure that the Headscale username does not end with `@`.](oidc.md#reference-a-user-in-the-policy)
