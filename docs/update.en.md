# Updates

[中文](update.md) | [Back to the README](../README.en.md)

mini-edr **does not update itself**. It tells you that there is a new version, and you decide when to install it.

The sensor reads kernel events, and with the response features it can end other programs. If it installed new versions by itself, whoever takes over the account that publishes them would control every host. A container that updates itself also needs the Docker socket, which is nearly the same as root on the host.

| What | How you know | How to update |
|---|---|---|
| Program and detection rules | the console and its notifications, or `./update.sh --check` | `./update.sh` |
| IP lists | `intel_entries` in `stats` | `python3 intel/update.py`; they are loaded by themselves |

## Install a new version

Run this in the folder that you got with `git clone`. It needs `git`, `curl` and the right to use Docker:

```sh
./update.sh             # the newest version; does nothing if you have it. Also for the first installation
./update.sh --check     # only ask. The exit code is 10 if there is a new one, otherwise 0
./update.sh 0.4.0       # this version
```

What the script does:

1. It gets the files and the ready-made image of the new version. Nothing is built on your host.
2. **It checks the origin**: [cosign](https://github.com/sigstore/cosign) must prove that the release workflow of this project built the image, from the same commit as the files. Without proof it stops and changes nothing. The first time it downloads the image of cosign (68 MB, a fixed version).
3. It updates the files in the folder. **Your changes to `compose.yaml` and other settings stay**; if they conflict with the new version, it stops and puts everything back.
4. It writes the image into `.env` as `MINI_EDR_IMAGE` and restarts the sensor and the console. The rest of `.env` stays as it is.
5. It waits until the new version watches and does not keep restarting. **If that fails, it puts the files back and starts the old version**; the exit code is 1.

Before you update:

- **Earlier alerts disappear.** An update replaces the container, and the alerts in `docker logs` and in the console go with the old one. Without a log collector, save them first: `docker logs mini-edr > alerts.jsonl`.
- The sensor stops for a few seconds, and what happens in that time is not recorded. Paused programs stay paused, and you can decide about them once the new version runs.
- **It is not for a changed program or changed rules**, because the ready-made image does not contain your changes; the script stops and says so. Build it yourself: delete `MINI_EDR_IMAGE` from `.env`, then run `git fetch --tags && git checkout -m v0.4.0 && VERSION=0.4.0 docker compose up -d --build`.
- Versions before v0.4.0 do not have this script: upgrade once as described in the [release notes of v0.4.0](https://github.com/and910805/mini-edr/releases/tag/v0.4.0). It is not for sensors that were started with `docker run` or as a plain program.

### What the check proves

It proves that GitHub built the image from the public source code, and that nobody replaced it on the way. **It does not prove that the source code is good**: if the account of the project is taken over, a malicious version passes too. Read the release notes before you install.

To check without installing: `./update.sh --verify 0.4.0`.

### Install automatically

If you accept that risk, let cron run the script, for example every Monday at four:

```
0 4 * * 1  cd /opt/mini-edr && docker logs mini-edr > "$HOME/mini-edr-alerts.jsonl"; ./update.sh >> "$HOME/mini-edr-update.log" 2>&1
```

Put it into the crontab (`crontab -e`) of the user who owns the folder; that user must be allowed to use Docker. Only this log file says why an update failed. The example replaces the alerts that it saved the last time.

## Notices about new versions

The [console](respond.en.md) asks GitHub when it starts, and then once a day. It shows a new version at the top of the page. If you set an address for notifications, you get one message for each version.

- Only the console connects. The sensor has no network.
- The question is only which version is the newest. It does not contain your version or anything about your host. GitHub sees your IP address.
- To switch it off, put `MINI_EDR_UPDATE_CHECK=false` into `.env` and run the command that starts the console again.
- A build with `docker compose up -d --build` has the version `dev`, which cannot be compared, so the console **does not ask and does not notify**. Run `./update.sh` once to get a release, or set `VERSION` when you build.

## IP lists

```sh
python3 intel/update.py
```

The sensor looks at the folder `intel` every 5 seconds. Once the files have changed and stay the same, it uses the new lists within about 15 seconds, without a restart. If a list has a mistake, the old ones stay in use, and the log says why; when the sensor starts again, it leaves out the file with the mistake. To look for it: `docker logs mini-edr 2>&1 | grep 'IP lists'`.

Once a day is a good rhythm:

```
17 5 * * *  cd /opt/mini-edr && python3 intel/update.py
```
