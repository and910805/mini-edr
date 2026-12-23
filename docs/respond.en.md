# Response and notifications

[中文](respond.md)｜[Back to README](../README.en.md)

An alert only says what happened. This page is about what comes next: **pause** the suspicious program, **notify** you, and let you **release** or **end** it. If it was a false alarm, the same alert does not come again.

All of this is off by default. Without it, mini-edr only watches and does not touch any program.

![The console: a service ran whoami through a shell; it is paused and waits for a decision](console-en.jpg)

## Switch it on

```sh
docker compose -f compose.yaml -f compose.respond.yaml up -d
docker compose -f compose.yaml -f compose.respond.yaml logs console   # shows the address of the console, with its key
```

The console can only be opened from the same computer. From another one, forward the port with SSH (`ssh -L 8470:127.0.0.1:8470 host`) and open the same address.

[`compose.respond.yaml`](../compose.respond.yaml) starts two containers:

| Container | Rights | Network |
|---|---|---|
| Sensor | `KILL` in addition to `BPF` and `PERFMON`, to pause programs of other users | none |
| Console | none; runs as a normal user | for the console, notifications and the [question for new versions](update.en.md#notices-about-new-versions) |

They share nothing but a socket. The part with a network has no rights, and the part with rights has no network.

The `command` in `compose.respond.yaml` replaces the one in `compose.yaml`. If you added options such as `-exceptions` or `-services`, add them there as well.

**AppArmor and SELinux**: where one of them is active, it may forbid the sensor to pause programs of other containers, such as a container with a different AppArmor profile. A `failed` record and a notification then say `AppArmor or SELinux on this host forbids it`; detection goes on. To solve it, add `security_opt: ["apparmor=unconfined"]` (for SELinux `label=disable`) to `mini-edr` in `compose.respond.yaml`; the sensor then has one restriction less. This follows from the rules of both and was not tested.

## What is paused

| Setting | What is paused | Effect |
|---|---|---|
| `-hold=program` (recommended) | The suspicious program that the service started, with everything it started | The service itself goes on |
| `-hold=container` | The whole container | The service does not answer until you decide |
| no `-hold` | Nothing by itself; you can still pause from the console or the command line | — |

Alerts of severity `high` and above do this. `-hold-level=medium` includes `medium`. Normal programs are then paused more often, so watch the alerts for a while first.

Programs are paused with the stop signal of the operating system (`SIGSTOP`). They stay in memory, and a released program goes on where it was. Nothing is lost.

**This comes after the fact. It does not prevent anything:**

- An alert appears after the action. What has already been done, such as a file written or data sent, is not undone.
- A program that ends quickly cannot be paused in time. The shell that started it is usually still there and is paused. If not, the list of what was done says "was not paused".
- If the alert is about **the service itself**, for example when a web application writes a web shell directly, `-hold=program` does not pause it, because that would cut off all users. The list says so, and you can pause the whole container from the alert.
- If the service waits for a paused program, that request waits until you decide.
- While a whole container is paused, its health checks fail. A platform that restarts such containers ends the paused programs with it.
- Only programs in containers are paused, also with `-host`.

Another program of the same user can resume a paused one. The sensor checks twice a second and pauses it again. The first time, it also notifies you.

## Decide

| Button | Result |
|---|---|
| **Release** | The program goes on. The next time, the same behaviour raises an alert and is paused again |
| **False alarm: release and do not report again** | The program goes on, and this kind of alert is remembered |
| **End it** | The program is ended (`SIGKILL`). Files that it left behind are not deleted |

### What is remembered

The rule, the chain of programs and the command; for files and connections also the path and the address. An alert is left out only if all of them are the same. An attacker who triggers the same rule with another command is still reported.

With **also similar ones**, the arguments of the command are not compared, and for files the exception covers every file with the same extension in the same folder. That suits jobs whose file names or arguments change each time. It is also wider, so be sure before you use it.

The console lists what is remembered, and you can remove each entry. Entries apply to all containers. For finer conditions, use [exceptions.example.yaml](../exceptions.example.yaml).

## Notifications

Create a file `.env` in the project folder with the address that receives them (a webhook), then run the command above again:

```sh
MINI_EDR_WEBHOOK=https://hooks.slack.com/services/…
MINI_EDR_LANG=en
```

| Receiver | Address | Format |
|---|---|---|
| Slack | `https://hooks.slack.com/services/…` | recognised |
| Discord | `https://discord.com/api/webhooks/…` | recognised |
| Telegram | `https://api.telegram.org/bot<token>/sendMessage?chat_id=<chat>` | recognised |
| Others | any address that takes JSON | `text`, `url` and `alerts` |

The formats follow the public documentation of these services and were tested with a local receiver. **Nothing was actually sent to Slack, Discord or Telegram.** The image of v0.3.0 has no CA certificates and cannot send to `https` addresses; v0.4.0 fixes that.

- You are notified about alerts of severity `high` and above, and when something was paused automatically, was not paused, or was paused again. `-notify-level` changes the severity.
- Alerts within two seconds come as one message. There are at least ten seconds between two messages.
- A message that cannot be sent is tried five times. After that it is dropped, and the log of the console says so.
- **Messages do not contain command lines**, because they can hold passwords. They do contain the name of the host, the ID of the container, names of programs and the reason of the alert.
- After a restart, the console goes on where it stopped.

While the console is open, "Notify me here" shows notifications of the browser as well.

## Command line

You can also decide without the console, in the sensor:

```sh
docker exec mini-edr /mini-edr ctl status
```

| Command | Meaning |
|---|---|
| `status` | What is paused, and what is remembered as a false alarm |
| `release NUMBER` | Let it go on. `-allow`: it was a false alarm; `-similar`: also similar ones; `-why "text"`: the reason |
| `release all` | Let everything go on |
| `kill NUMBER` | End it |
| `pause ALERT` | Pause what an alert is about. `-container`: the whole container |
| `pause CONTAINER` | Pause a whole container, by at least 4 characters of its ID |
| `allow ALERT` | The alert was a false alarm; same options as `release` |
| `forget NUMBER` | Remove a remembered false alarm |
| `watch` | Print alerts and decisions as they come, one JSON object per line |

The number of an alert is its `alert_id` in the output.

## When the sensor stops

Paused programs **stay paused**, and the sensor says so when it stops. Start it again with the same state folder to decide.

To switch this off, run `ctl release all` before you remove the containers. If the sensor is already gone, restart the affected containers.

What is in the state folder (`-state`):

| File | Content |
|---|---|
| `holds.json` | what is paused |
| `allowed.json` | remembered false alarms |
| `numbers` | used alert numbers, so that none comes twice |
| `control.sock` | the socket for the console and `ctl` |

`holds.json` and `allowed.json` contain command lines. Only root can read them.

## Security

- **Whoever can open the socket or has the key can pause and end programs in containers, and can silence alerts.** Protect both like administrator access.
- By default the console only accepts connections from the same computer, and they are not encrypted. Do not expose it. Use SSH, or put it behind a reverse proxy with TLS and a login, and set its public address with `-url`.
- The key is random and made at the first start. It is kept in the volume of the console and appears in its log. To replace it, delete that volume and start again.
- Names of programs, paths and command lines come from the attacker. The console shows them as text only, and a Content-Security-Policy forbids any other code.
- Attackers can trigger alerts on purpose, which pauses what they started themselves. With `-hold=container` this stops the service, so use it only where an outage is better than a leak.

## Options

Sensor:

| Option | Meaning |
|---|---|
| `-state folder` | keeps decisions and holds the socket; the options below need it |
| `-hold program\|container` | what is paused automatically |
| `-hold-level high\|medium` | from which severity on; `high` by default |
| `-state-group number` | a group that may use the socket |

Console (`mini-edr console`):

| Option | Meaning |
|---|---|
| `-listen address` | `:8470` by default |
| `-url URL` | the address under which you open the console, for links in messages |
| `-notify-level low\|medium\|high` | from which severity on you are notified; `high` by default |
| `-webhook-format format` | `json`, `slack`, `discord` or `telegram`; by default taken from the address |
| `-lang en\|zh` | language of the messages; `MINI_EDR_LANG` does the same |
| `-update-check=false` | do not ask GitHub for new versions; `MINI_EDR_UPDATE_CHECK=false` does the same, see [updates](update.en.md#notices-about-new-versions) |
| `-state`, `-data` | the state folder of the sensor, and a folder of its own |

Without Docker, the same program does both:

```sh
mkdir -p /var/lib/mini-edr/state /var/lib/mini-edr/console
./mini-edr -alerts-only -state /var/lib/mini-edr/state -hold=program
./mini-edr console -listen 127.0.0.1:8470 -state /var/lib/mini-edr/state -data /var/lib/mini-edr/console
```

## Test

`python3 test/respond.py` checks all of this with real attacks. Whether a program really stops, goes on after its release, and leaves the service alone is seen from a file that it keeps writing to. The test pauses anything that looks like an attack in any container, so it does not begin while others are running.
