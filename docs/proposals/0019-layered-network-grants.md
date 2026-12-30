# 0019: Layered network grants

Status: accepted by the owner, 2026-12-30 (the calls, their names and the three recommendations at the
end, with "go with what is simple"). HS-354. Stage 1 is being built.

**hostside only stores and enforces. The client decides.** Whether a request is reasonable, who
may ask, and for how long is the business of the program on hostside's API. Code in the guest has
no call that gives it a grant.

## The problem

A sandbox has one list of hosts and one clock. When the clock runs out, everything closes. So a
long session loses its model (HS-354), and "API x for 15 minutes" can't be said beside "x and z
until I take them back".

## The design

A sandbox holds any number of **network grants**. Each has a name the client chooses, its hosts
(profiles, hosts of the client's own, or both), and an end.

- **A host is open while any grant covers it.**
- **Each grant ends, or is withdrawn, alone.** Connections to a host that another grant still
  covers are not touched.
- **A grant is never merged into another,** even when another covers all of it: when the wider one
  is withdrawn, the narrower one still holds.

| name | hosts | ends |
|---|---|---|
| `lookup` | `x.example.com` | 12:15 |
| `reports` | `x.example.com`, `z.example.com` | when withdrawn |

At 12:15 `lookup` goes and nothing closes. If `reports` is withdrawn at 12:05 instead, z closes
at once and x at 12:15.

## The calls

```
PUT    /v1/sandboxes/my-app-1/network/grants/lookup
       {"allow": ["x.example.com"], "for_ms": 900000}

PUT    /v1/sandboxes/my-app-1/network/grants/reports
       {"allow": ["x.example.com", "z.example.com"], "until": "withdrawn"}

DELETE /v1/sandboxes/my-app-1/network/grants/reports
```

- **The end is always stated:** `for_ms`, or `until` with a time or `"withdrawn"`. A call without
  one is refused, so nothing stays open because somebody forgot.
- **The client names the grant,** so a call whose answer was lost can be sent again and leaves one
  grant, not two. Sending a name again replaces that grant: this is also how one is extended.
- **A create takes the same,** as `"network": {"model": {"profile": "vendor-anthropic", "until":
  "withdrawn"}}`.
- **On the command line:** `hostside open my-app-1 lookup --allow x.example.com --for 15m`, and
  `hostside close my-app-1 lookup`.

## The old call and the new ones

**`PUT …/profile` states the whole network. The new calls touch one grant.** That is all there is to
tell apart.

- What `profile`, `profiles` and `allow` give, on a create or with `PUT …/profile`, is one more grant,
  named `default`, with today's limit (15 minutes unless the profile says otherwise) and today's clock.
- `PUT …/profile` leaves `default` alone and removes every other grant: a client that sends
  `deny-all` must still get no network.
- `default` is shown, and can be closed, like any grant. It can't be written by the new calls, because
  its end is the host's to give.
- `profiles` and `allow` on the sandbox object say the whole network too: everything open now.

## The rules

- **Who may give one** follows the config's `widen`, as it is: a trusted client with no `widen`, for
  whatever it may name today; a client on `own-profiles`, for the profiles its config gives it; a
  client on `tighten-only`, none. On a sandbox an operator revoked they are refused. (The owner added
  `own-profiles` on 2026-12-30: trust is not needed to keep a listed profile open.)
- **Which hosts:** a grant names what the client may name today, profiles or its own hosts. A profile
  that is `deny-all` or allows every host can't be in a named grant.
- **A name** is 1 to 32 of `a-z`, `0-9` and `-`, starting with a letter or a digit, and not `default`.
- **At most** 32 grants, and 100 different hosts in all (today's limit).
- **A stop** keeps the grants. Their times run on while the sandbox is stopped, and a resume never boots
  one that has ended. `default` starts its clock again, as today.
- **An extend** changes no grant.
- **A copy** has only the grants its own create states. An environment keeps `default` alone.
- **An operator's revoke** removes every grant.
- **A named grant ends on time,** by the mechanism that ends a capability's. `default` ends at the sweep,
  as today. If the network can't be narrowed, the sandbox is stopped, as today.
- **The warning** comes 5 minutes before a host really closes and names the hosts. A grant that ends
  while others cover its hosts gives no warning and no notice, and nor does one given for less than
  the warning time give a warning.
- **Shown:** the sandbox object has `network`, in the shape a create takes: each grant by name, with its
  profiles, hosts and `until` (a time, or `"withdrawn"`). `hostside show` prints them. The audit has a
  row for each grant given, withdrawn or ended.

## What it costs

- **A grant with no end is a longer way out for hostile code** in that sandbox: it can reach those
  hosts until the grant is withdrawn or the sandbox stops, where today it is a day at most.
- Two parts of a client that choose the same name replace each other's grant.

## Stages

1. **Network grants,** as above. This settles HS-354: foreman gives its model's profile until withdrawn.
2. **The same for the gateway's capabilities.** They have an end each today, but one end a name, so
   a second request overwrites the first. This changes calls that exist, so it gets a page of its own.

## What its first users said (2026-12-30)

- **foreman** needs one grant, given at the create, with no end, that holds through every extend. It
  ends a chat ahead of the limit it reads in `/v1/status` (`profile_networks`, `open_secs`). That
  stays the limit of a profile named the old way; a grant's end is read on the sandbox object, so
  foreman changes where it looks.
- **The bot** needs one standing set of hosts that lasts over a stop and resume. If something later
  gives it temporary grants, that may be a second process that doesn't know of the first: so neither
  may have to send the other's grants back, and neither may use `PUT …/profile`.
- **No reason or requester is stored.** The client has the name to keep its own records by, and
  such a text may be a model's.

## Decided (the owner, 2026-12-30)

1. The calls and names above: yes.
2. `PUT …/profile` goes on stating the whole network, as long as code and contract stay simple.
3. No ceiling for an operator on a client's grants. This changes what a host promises about how
   long a network stays open, and the owner finds the new behaviour the better one.
