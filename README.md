# rwa-watch

A program that watches tokens on EVM chains and tells you when something important changes: who can mint, freeze or pause,
which code the token runs, whether the price is fresh, whether redemptions are paid in time. It also watches who controls
other contracts, such as a vault or a list of roles.

It repeats the checks of [rwa-inspect](https://github.com/DevLab-RWA/rwa-inspect), compares the result with the last one
and sends the differences to Slack, Telegram, a webhook or the terminal. It holds no keys to money and sends no
transactions. It reports what happened; it does not prevent it.

## Quick start

You need no programming experience, only a terminal: Terminal on macOS and Linux, PowerShell on Windows.

**1. Download the program** for your system and the file `SHA256SUMS` from the
[releases](https://github.com/DevLab-RWA/rwa-watch/releases). Most Macs since 2020 need `macos_arm64`, older ones
`macos_amd64`. To make sure that the file is genuine, [check it](#checking-a-release) before you rename it.

**2. Prepare the file.** On macOS, run these lines in the terminal, with the name of the file you downloaded:

```
cd ~/Downloads
mv rwa-watch_v1.3.0_macos_arm64 rwa-watch
chmod +x rwa-watch
xattr -c rwa-watch
```

The last line is needed because the program is not notarized by Apple, and macOS blocks such files from a browser. On
Linux, do the same without the last line.

On Windows, run in PowerShell:

```
cd ~\Downloads
ren rwa-watch_v1.3.0_windows_amd64.exe rwa-watch.exe
```

Windows can warn about an unknown publisher, because the program is not signed with a Windows certificate.

**3. Get a free key.** The program reads the blockchain through a node, and services such as
[Infura](https://www.infura.io) give access to one. Create an account, open the list of API keys and copy the API key. The
key does not control any money. Do not publish it, because others could use up your limit.

**4. Write the settings.** Create a text file `config.yaml` in the same folder. This one watches USDC:

```yaml
targets:
  - name: USDC
    chainId: 1
    address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
    rpc: "https://mainnet.infura.io/v3/${INFURA_API_KEY}"
```

The spaces at the beginning of the lines matter. Leave `${INFURA_API_KEY}` as it is: the program puts the key there
itself, so the file stays free of secrets.

**5. Start it.** On macOS and Linux, put your key in place of `your-key`:

```
export INFURA_API_KEY=your-key
./rwa-watch check --config config.yaml
./rwa-watch run --config config.yaml
```

On Windows:

```
$env:INFURA_API_KEY = "your-key"
.\rwa-watch.exe check --config config.yaml
.\rwa-watch.exe run --config config.yaml
```

`check` tests the settings and the access to the node. `run` works until you press Ctrl+C or close the terminal. The first
check only remembers the state of the token; from the second one on, you see what changed. The program continues from the
same place after a restart.

Any other service that gives the address of a node works too. Put its whole address into `rpc`, with the key as a variable.
None of these services is connected with this project.

## Getting messages

Add a recipient to the settings and name it in `notify`:

```yaml
recipients:
  team:
    type: slack
    url: "${SLACK_WEBHOOK_URL}"
  phone:
    type: telegram
    token: "${TELEGRAM_BOT_TOKEN}"
    chat: "123456789"

targets:
  - name: USDC
    # the lines from step 4
    notify: [team, phone]
```

Set the variables the same way as the key. For Slack, create an
[incoming webhook](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks). For Telegram, create a bot
with [BotFather](https://core.telegram.org/bots/tutorial), write it a message and find your chat number with
`https://api.telegram.org/bot<token>/getUpdates`. Then send a test message:

```
./rwa-watch check --config config.yaml --send-test
```

A message that cannot be delivered stays in the queue and is sent again later. The messages behind it wait at first; after
five failed attempts they are sent without it. `check` lists the queue.

### Webhook

```yaml
recipients:
  server:
    type: webhook
    url: "https://example.com/hook"
    secret: "${WEBHOOK_SECRET}"
```

The body is one event as JSON. To check that it is genuine, compute HMAC-SHA256 with the secret over the value of
`X-RWA-Watch-Timestamp`, a dot and the body, and compare it with `X-RWA-Watch-Signature`, which starts with `sha256=`.
Reject old timestamps. If a connection breaks, the same event can come twice; `X-RWA-Watch-Id` stays the same. An event
with `withdraws` takes back the event with that ID.

## Other contracts

A token can stay the same while someone takes over a contract next to it: the vault that holds the money, or a separate list
of roles. Give each such contract its own target with `type: contract`:

```yaml
targets:
  - name: vault
    type: contract
    chainId: 1
    address: "0x..."
    rpc: "https://mainnet.infura.io/v3/${INFURA_API_KEY}"
```

The program then reports a new owner, a role given or taken away, new code, and changes of the Safes and timelocks behind
these rights. The documentation of a project usually lists the addresses of its contracts. Lending markets built on Aave v3
keep their roles in a contract named `ACLManager`. A Safe or a timelock can be a target too. `check` says when it finds
nothing to compare in a contract.

## Rules

| Rule | Reports | Works for |
| --- | --- | --- |
| `role-change` | someone got or lost a right, or a transfer of the admin role is scheduled | any token or contract |
| `signer-change` | owners, threshold, modules or code of a Safe, delay or proposers of a timelock, new code of a contract that has rights | any token or contract |
| `upgrade` | new code or proxy admin, or a replaced contract the token depends on | any token or contract |
| `enforcement` | pause, freeze, block, forced transfer | ERC-7943, ERC-3643, common stablecoins, DevLab platform |
| `disclosure-change` | another disclosure link; with `fetch: true` also another document | tokens with `disclosureURI()` |
| `auditor-change` | a change of the auditor is scheduled, done or cancelled | DevLab platform |
| `supply-attestation` | a mint or burn without the auditor's approval | DevLab platform |
| `redemption-sla` | a redemption request waits longer than promised | DevLab platform |
| `allowlist-freshness` | a holder's approval has ended | DevLab platform |
| `oracle-stale` | the price was not updated in time | needs settings |
| `oracle-deviation` | two price sources differ too much | needs settings |
| `supply-reserve` | the supply is above the reported reserve | needs settings |

All rules but the last three are on without being named. DevLab platform means tokens of
[rwa-platform-evm](https://github.com/DevLab-RWA/rwa-platform-evm); [docs/adapters.md](docs/adapters.md) explains how to
support another design.

```yaml
    rules:
      enforcement: off
      oracle-stale:
        feed: "0x..."        # not needed if rwa-inspect finds it
        calendar: weekdays
        maxAge: 24h
      oracle-deviation:
        secondFeed: "0x..."
        maxDeviationBps: 100 # 1%
      supply-reserve:
        reserveFeed: "0x..." # must count in whole tokens
      allowlist-freshness:
        maxQuiet: 30d        # also report a registry nobody has touched for so long
```

Feeds must answer like Chainlink feeds: `latestRoundData()` and `decimals()`.

Events with the rule `check-failed` are about the checks themselves and cannot be switched off. The recipients get one when

- the checks of a target have failed for three hours in `run`, or its node shows no new block for six;
- the answers of a contract are too long or take too long to read. A contract can do this on purpose to hide a change.

Another event says when this is over. If you restart `run` while its checks fail, that second event does not come.

A new version can see more than the old one. After an update, the first check can report a right to upgrade that was there
before but was not shown.

### Calendars

A daily price is not updated on weekends, so its age alone would cause false alarms. With `weekdays`, the hours of Saturday
and Sunday do not count towards `maxAge`. `always-open` counts all hours. For holidays or a fixed time of publication, write
your own file:

```yaml
timezone: America/New_York
workdays: [mon, tue, wed, thu, fri]
holidays: ["2027-01-01"]
publishAt: "17:00"
```

```yaml
calendars:
  fund: fund-calendar.yaml
```

With `publishAt`, the next price is expected at that time on the working day after the last update. Use `grace` instead of
`maxAge` to say how late it can be; the default is `1h`.

### Redemption term

`disclosure: signed.json` in a target names a document of
[rwa-disclosure](https://github.com/DevLab-RWA/rwa-disclosure). `redemption-sla` then uses the settlement time the issuer
promises there. Without it the rule uses the timeout of the contract and says so. The program does not check the signature
of the document; do that with `rwa-disclosure verify`.

## Settings of a target

| Setting | Default | Meaning |
| --- | --- | --- |
| `type` | `token` | `contract` for a contract that is not a token |
| `interval` | `1h` | time between full checks |
| `poll` | `5m` | how often to look for events that start a full check at once |
| `confirmations` | `finalized` | wait for final blocks, or for this number of blocks |
| `notify` | `[stdout]` | recipients; `stdout` is the terminal |

On Ethereum a block becomes final after about 15 minutes. With a small number of `confirmations` messages come sooner. If the
chain then replaces a block, the program sends a message that withdraws the event. If the change is still there, it is
reported again; only an event read from a block that stayed is not withdrawn. The program remembers the last eight checks; if
the chain replaces more than that, it says so and withdraws only the events after the oldest one. Some nodes give a new block
before its events, so with a number of `confirmations` the program reads the last 100 blocks again each time.

A full check of one token makes from about a hundred to several hundred requests. If your plan runs out, make `interval` and `poll` longer. At the top level, `state` names
the file with the results (`rwa-watch.db` next to the settings) and `metrics` an address such as `127.0.0.1:9464` for
Prometheus.

[config.example.yaml](config.example.yaml) is a file to start from.

## Without a running service

`once` checks every target one time, prints the events and also sends them to the recipients. It suits cron and CI:

```
./rwa-watch once --config config.yaml --format json
```

| Exit status | Meaning |
| --- | --- |
| 0 | nothing changed |
| 1 | there are events |
| 2 | a check or a delivery failed, or the settings are wrong |

`replay` shows what the rules would have reported in the past. It needs an archive node, which a free Infura key includes:

```
./rwa-watch replay --config config.yaml --from-block 26600000 --to-block 26700000
```

## Events

[schema/event.v0.schema.json](schema/event.v0.schema.json) describes the format. `severity` is `info`, `medium` or `high`.
`evidence` has the calls and logs behind the event, so that anyone can repeat them; answers longer than 4 KB are left out.

Changes found by comparing two checks are always sent. Of the events that contracts emit, a rule sends at most 50 for one
check and takes them from different kinds. One more event counts the rest and lists up to 500 of them in `after`. If a contract
emits more events than can be read, the check goes on without them and an event names the blocks.

## Checking a release

Each release has a `SHA256SUMS` file with the checksum of every program. On macOS, run
these lines and check that the line of your file ends with `OK`:

```
cd ~/Downloads
shasum -a 256 -c SHA256SUMS --ignore-missing
```

On Linux:

```
cd ~/Downloads
sha256sum -c SHA256SUMS --ignore-missing
```

On Windows, run these lines and compare the hash with the one in the list; capital letters do not matter:

```
cd ~\Downloads
Get-Content SHA256SUMS
Get-FileHash rwa-watch_v1.3.0_windows_amd64.exe
```

The release workflow also signs the files with a GitHub build attestation. With the [GitHub CLI](https://cli.github.com):

```
gh attestation verify SHA256SUMS --repo DevLab-RWA/rwa-watch
```

With Go 1.26.12 or later you can also install the program with
`go install github.com/devlab-rwa/rwa-watch/cmd/rwa-watch@latest`.

## Limitations

- The program reports changes after they happen. It cannot stop them, and with final blocks a message comes at least as
  late as the block becomes final.
- Silence is not proof that all is well: the program or the network can be down. Watch the metric
  `rwa_watch_last_block_timestamp_seconds`, which also stops when the node is stuck, or the exit status of `once`. With a
  stuck node, `once` ends normally and only writes a warning.
- It sees what [rwa-inspect](https://github.com/DevLab-RWA/rwa-inspect) sees and has the same limitations. Rights that a
  report leaves `undetermined` are followed only through known events such as `RoleGranted`.
- A change that is undone between two full checks is noticed only if the contract emits a known event. This is not the case
  for Safes, timelocks and price feeds.
- Some contracts run code of another contract in a way the program does not know. If such a contract passes every call on, the
  program compares the contracts named in its storage. This can miss a change or report a harmless one. `check` says when a
  target is such a contract.
- The program does not look for the contracts around a token. Name each of them in its own target.
- In other contracts it reads functions such as `owner()`, roles of the OpenZeppelin `AccessControl` design and common proxies.
  It does not read roles of an `AccessManager`, and it does not know what else the owner can do. If a contract lists the
  members of its roles itself, roles with unusual names are followed only through `RoleGranted` and `RoleRevoked`.
- Some nodes give the full event history only at times. A role changed while it is missing is reported at once, and can be
  reported again when the history is back.
- `redemption-sla` follows up to 2000 waiting requests at a time.
- While a token is paused, some rights cannot be tested. A change made during a pause can be reported after it.
- ERC-3643 tokens have no event for a forced transfer, so `enforcement` does not see it there.
- `allowlist-freshness` needs the full event history of the registry once. If the node does not give it, the rule is off, and
  the program says so.
- If the node gives no events for the time since the last check, the check fails instead of skipping them. After a long
  stop, a node that gives events in small pieces can take hours. Delete the state file to start anew.
- A node that lies can hide a change or invent one.
- An event is stored before it is sent. If the program is killed while it sends, the message can come twice. If `once` is
  killed, its output can lack events that are already stored.
- Only one service can use a state file at a time.
- The code has not had an external security review.

## License

Apache-2.0. See [LICENSE](LICENSE).
