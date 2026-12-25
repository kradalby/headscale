# Move from Tailscale

Headscale can read a tailnet of Tailscale's service through its API and create
the same users, policy and nodes. Each device keeps its name and its Tailscale
IP addresses, so peers, policy and firewall rules that name them keep working.

Both commands need an API key of the tailnet, made in the admin console under
**Settings > Keys**. Give it in the environment, as the key itself or as
`file:` and the path of a file that holds it; the commands refuse it on the
command line, and print no part of it beyond `tskey-api-`.

## Check

`verify` reads the tailnet and prints a checklist in Markdown. It needs no
running server.

```console
TAILSCALE_API_KEY=file:/run/secrets/ts headscale tailscale verify > checklist.md
```

The checklist has a part for each thing an import does with a feature the
tailnet uses:

- **Fix in Tailscale before the import**: what blocks. The import refuses to
  run until the tailnet stops using it.
- **Set in Headscale by hand**: what Headscale has and the import
  cannot set. DNS and tailnet settings that are one value in the configuration
  file come as a part of it, ready to paste; the note of each other item says
  what to do. Each auth key, API key and OAuth client that still works comes as
  the command that makes it again; a client without a scope Headscale knows has
  none. The secrets are new: hand them out again.
- **Lost**: what Headscale has no place for.
- **Carried over**: what the import brings.
- **Not checked**: what the API key could not read.

Each item has its ID in [Tailscale
compatibility](../ref/tailscale-compat.md), a row of the tables or one of the
checks after them, what to do about it, and every place the tailnet uses it.
Change the tailnet and run `verify` again: an item that is fixed is gone.

`verify` exits 1 when a finding blocks the import, as it does when it fails.
`--tailnet` names another tailnet than the key's own, and `-o json` prints the
report for a script, with `importable` for the verdict.

Without a server, `verify` compares the settings of the tailnet with a
Headscale at its defaults, which are not Tailscale's: MagicDNS and "override
local DNS" are on in Headscale until they are turned off, and keys never
expire (`node.expiry: 0s`) where Tailscale's expire after 180 days. `import`
compares them with the running server, and warns only of a setting that server
holds otherwise. HTTPS certificates are not compared: they need a DNS provider
too, so the item stays when they are on in Tailscale.

## Import

`import` runs the same check against the running server, stops when anything
blocks, and otherwise asks the server for a dry run, shows what it would create,
and asks to go on. The server writes everything or nothing, and takes no import
of more than 1 MiB.

```console
TAILSCALE_API_KEY=file:/run/secrets/ts headscale tailscale import --dry-run
TAILSCALE_API_KEY=file:/run/secrets/ts headscale tailscale import
```

Run it on a server whose policy is stored in the database
(`policy.mode: database`): the import sets the policy. Users that already
exist with the same name are reused, when the email and the provider identifier
the import gives them are their own; else the import is refused. The server
refuses the import, naming each device or user, when an ID, an address, a
machine key or a name is already taken.

When the import answers that it was written, or may have been, but is not all in
force (`import_unsettled`), restart Headscale: it then loads what the database
holds. Look with `headscale users list` and `headscale nodes list` whether the
import is there before you send it again. Until the restart the server takes no
other import, and the machines of this one may not be able to register.

## What comes over

- **Users**, by login name. A login that is an email address also becomes the
  user's email. GitHub (`name@github`) and passkey (`name@passkey`) logins keep
  their name and have no email: they come back with a pre-auth key, or log in
  once bound with `headscale users bind`. An email login
  that is no valid Headscale user name, such as `alice+ops@example.com`, keeps
  the login as its email and gets it as name with `_` for each character a name
  cannot hold, less any a name cannot start with (`alice_ops@example.com`); the
  import is blocked when two users would get one name, when such a login is no
  email, or when the policy names that new name for someone else. Headscale has
  no user status: a suspended user, or one waiting for approval, blocks the
  import until it is reinstated or removed.
- **Policy**, as written: users in it are matched by the same login names,
  which Headscale finds by email first.
- **Devices**, with their node ID, stable ID, machine and node keys, name,
  addresses, owner or tags, approved routes, key expiry and approval. Keeping
  the ID lets a running client switch servers without a restart: it knows the
  peers that have not moved yet by the same ID and key. Where the checklist
  names a device under `device.id-lost`, restart the clients that move. Keeping
  the stable ID (`nodeId`, such as `nL1Yo8ZY1f11CNTRL`) keeps an exit node a
  client picked, and API clients that hold `nodeId`, working.

What does not come over, and why, is in the "lost" and "by-hand" rows of
[Tailscale compatibility](../ref/tailscale-compat.md): among them ephemeral
devices, devices and users shared in from other tailnets, roles, DNS settings,
keys, webhooks and log streams. Set DNS and the other by-hand settings in the
configuration file before clients connect; the checklist of `verify` holds
them. `node.expiry` matters most, and before the import: a device that has key
expiry on and no date gets one from it then. A user's login with a new node key
takes its date from it when neither the client nor the identity provider gives
one. The default is never.

`--api-url` reads a Headscale in place of Tailscale. Update the old server to
the version of the new one first: an older one leaves settings out. The API says
less than the old server knows, so do these by hand.
`headscale generate config --running` on the old server shows the settings in
force, `HEADSCALE_*` variables included. It hides secrets: the values of a DNS
provider, but its name and `file:` references, stand as `<redacted>`, and a user
in the URL of a nameserver is left out.

- **`node.expiry`** comes in whole days, and one under a day reads as never.
  Give the new server the value of the old one before the import. The date of
  each device comes over.
- **DNS** is not in it. Before clients connect, give the new server the `dns`
  settings of the old one, the hidden values too, the files they name, and the
  variables only the DNS provider reads.
- **Users** with an email come under it alone, without their user name or
  provider identifier. Before the import, write the email in the policy where
  it has the user name (`alice@`), and bind the users again after it.
- **API keys** are not listed. Look with `headscale api keys list` on the old
  server and make them again.

## Point clients at Headscale

Move subnet routers and exit nodes first: a client that moved reaches a device,
and the routes behind it, only once that device has moved too.

An imported node is waiting for its device. Log each device in to Headscale
with a pre-auth key of its owner; it lands on its node by machine key and keeps
its addresses. This key serves all of Alice's devices for a week:

```console
headscale auth keys create alice@example.com --reusable --expiry 7d
tailscale up --login-server https://headscale.example.com --authkey <key> --force-reauth
```

`tailscale up` refuses to run when it is not given every setting of the client
that is not at its default, and names the flags to add. A subnet router repeats
its routes:

```console
tailscale up --login-server https://headscale.example.com --authkey <key> --force-reauth --advertise-routes 10.0.0.0/24
```

A tagged device needs a tagged key, with the same tags:

```console
headscale auth keys create tag:server --reusable --expiry 7d
```

### OpenID Connect

!!! warning "Bind imported users before they log in with OpenID Connect"

    Headscale finds the user of an OpenID Connect login by issuer and subject,
    which Tailscale's API does not give. A login of an imported user that is
    not bound therefore creates a second user. When both have the same email,
    the policy finds two users for it and matches neither: that email in a
    rule stands for no device any more, the imported ones neither.

Bind each imported user to its identity before it logs in, in one of two ways:

- `headscale users bind <user> <provider-id>` for each user, with the provider
  identifier (issuer and subject) the user has at your provider.
- [`oidc.bind_local_users_by_email`](../ref/oidc.md) for the time of the move:
  the first login with a verified email takes over the one local user that has
  that email. Read its warning first, and turn it off when the users have
  logged in.

Check that your provider sends the email as verified. A login sets the user's
name and email from the provider. Unless `oidc.require_verified_email` is off, it
clears an email that is not verified. A policy that names the user by an email
or a name such as `alice@github` that the login changed can then stop finding
them. Compare it with `headscale users list` after the login, and write in the
policy what the user has now.

When a second user was made anyway: find it by its `providerId` in
`headscale users list -o json`; its name and email can differ from those of the
imported user. When the login got as far as making a node, delete that node
(`headscale nodes delete`). Then delete the second user by its ID
(`headscale users delete`), bind the imported user, and log the device in again.
