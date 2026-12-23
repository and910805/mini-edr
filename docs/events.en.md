# Output format

[中文](events.md) | [Back to the README](../README.en.md)

mini-edr writes one JSON object per line to standard output. Warnings and errors go to standard error. A field without a value is left out.

The version of the format is `schema` 1, shown in the `ready` record. New fields do not change it. Renaming or removing a field, or changing its meaning, raises it by one.

## Records

| `type` | Written when | With `-alerts-only` |
|---|---|---|
| `ready` | the sensor starts watching | yes |
| `exec` | a program starts | |
| `file` | a regular file is opened for writing | |
| `rename` | a file or symbolic link is renamed, or a file gets a hard link | |
| `symlink` | a symbolic link is created | |
| `read` | a file with credentials is opened for reading | |
| `delete` | a log or a command history is deleted | |
| `chmod` | a file becomes setuid, or setgid and executable | |
| `trace` | a process gains access to the memory of another | |
| `socket` | a packet socket or a raw socket is created | |
| `crash` | a process ends because of SIGSEGV or a similar signal | |
| `connect` | `connect()` is called for an IP address, whether it succeeds or not | |
| `alert` | a rule matches; has all fields of the event that caused it | yes |
| `response` | a program was paused, released or ended, or a false alarm was remembered or removed; only with `-state` | yes |
| `stats` | every minute, and also when lost events are noticed and when the sensor stops | yes |

## Fields of every record

| Field | Meaning |
|---|---|
| `type` | the kind of record |
| `time` | when it happened (UTC), taken from the kernel, not when it was written |
| `host` | the host name, or the environment variable `NODE_NAME` if set |

## The program

In every record except `ready` and `stats`.

| Field | Meaning |
|---|---|
| `container`, `container_id` | the first 12 digits of the container ID, and all 64. Missing for programs outside containers |
| `pid`, `ppid` | PIDs on the host, not those inside the container |
| `process_id`, `parent_process_id` | PID and creation time, so they stay unique when a PID is used again. Use these to connect the records of a process |
| `uid` | the user ID as seen by the host |
| `chain` | what started what inside the container, oldest first, at most 8, for example `node > sh > id` |
| `exe` | path of the program; only its name if it was running before the sensor started |
| `link` | the name used to start the program, if the program is really called something else, as when `/tmp/x` leads to `/bin/sh`. `exe` (or `script`) is the real path then |
| `script` | path of the script, if one was run; `exe` is then the interpreter |
| `args` | the command line, at most 2,048 bytes |
| `args_truncated` | the command line was longer, and `args` is incomplete |
| `shortened` | the record was too long and some texts were cut, so that no line exceeds the 16 KiB of a Docker log |

## Fields of single events

| Record | Field | Meaning |
|---|---|---|
| `exec` | `cwd` | working directory |
| `file` | `path`, `created`, `emptied` | the file; `created` if it did not exist before (on the kernel of RHEL 8.10, it can also be an empty file that was there), `emptied` if its content was removed |
| `rename` | `from`, `path` | old and new path. Recorded before the kernel does it, so failed attempts are included |
| `symlink` | `from`, `path` | where the link leads, and the link itself. Recorded before the kernel creates it |
| `read`, `delete` | `path` | the file |
| `chmod` | `path`, `mode` | the file and its new mode, for example `4755` |
| `trace` | `target_pid` | the other process, as a PID on the host |
| `socket` | `proto` | `packet`, or `raw:<protocol number>` |
| `crash` | `signal` | for example `SIGSEGV` |
| `connect` | `dest`, `proto` | address and port; `tcp` or `udp` |

Paths start at the root of the container, also for a process that changed its root with `chroot`. `path` is missing if it is longer than about 1,024 bytes or deeper than 48 levels, and so is `cwd`.

## Alerts

| Field | Meaning |
|---|---|
| `alert_id` | number of the alert. With `-state`, it does not come again after a restart; without, it starts at 1 |
| `rule` | `EDR-001` to `EDR-029`, or `sigma:<rule ID>` |
| `severity` | `critical`, `high`, `medium`, `low` or `informational` |
| `reason` | explanation, or the title of the Sigma rule |
| `attack` | MITRE ATT&CK techniques |
| `parent_args` | command line of the previous program in `chain` |
| `rule_author`, `rule_url` | author and address of a Sigma rule; for IP intelligence, `rule_url` is the source of the list |

```json
{"type":"alert","time":"2026-12-22T17:46:12.478351Z","host":"web1","rule":"EDR-003","severity":"high","reason":"node ran the discovery command id through a shell","attack":["T1033"],"container":"b729404ef2f2","container_id":"b729404ef2f2…","pid":3292,"process_id":"3292-55956389944763","ppid":3291,"parent_process_id":"3291-55956388561604","uid":0,"chain":"node > sh > id","exe":"/usr/bin/id","args":["id"],"cwd":"/app","parent_args":["/bin/sh","-c","id"]}
```

## response

See [response and notifications](respond.en.md).

| Field | Meaning |
|---|---|
| `action` | `paused`, `released`, `killed`; `ended`: by itself; `resumed`: another program resumed it, and it was paused again; `skipped`: not paused, because the alert is about the service itself or the program had ended; `failed`: could not be paused; `allowed`: a false alarm was remembered; `forgotten`: it was removed |
| `hold` | number of what is paused |
| `alert_id` | the alert that this is about |
| `scope` | `program` or `container` |
| `by` | the rule that caused it, or `user` for your decisions |
| `processes_held` | how many processes are paused |
| `message` | explanation |

## ready

| Field | Meaning |
|---|---|
| `schema`, `version`, `kernel` | versions of the format, the program and the kernel |
| `sigma_rules`, `sigma_skipped`, `sigma_commit` | number of Sigma rules in use, those not used and why, and their version |
| `intel_entries` | number of entries in the IP lists |
| `exceptions` | number of exceptions |
| `services` | service names added with `-services` |
| `disabled` | events that this kernel cannot report; missing if all work |

## stats

All numbers count from the start.

| Field | Meaning |
|---|---|
| `events` | events received from the kernel |
| `lost`, `lost_by_kind` | events lost because the buffer was full, in total and by `process`, `file` and `connect` |
| `alerts` | alerts written |
| `suppressed` | alerts not written because of an exception |
| `repeated` | alerts not written because they were repetitions |
| `rate_limited` | alerts not written because the same container had more than 100 of the same kind within a minute |
| `skipped_by_kernel` | how often the kernel skipped an eBPF program because it was still running on that CPU. Happens when an interrupt gets in between; usually zero |
| `processes` | processes known at the moment |
| `uptime_s` | running time in seconds |
| `intel_entries` | entries in the IP lists now in use; changes when the lists do |

Once an eighth of the buffer is waiting, each container may add 2,000 program starts and 2,000 other events per second; the rest counts as lost. A flood from one container therefore does not hide what others do.

Treat `process` in `lost_by_kind` as an alarm: the process tree may be incomplete, and somebody may be flooding the sensor on purpose. Restart the sensor once the cause is known.

## What to monitor

- No `stats` for more than two minutes: the sensor has stopped.
- `lost` or `rate_limited` grows: some events were not checked, or some alerts were not written.
- `ready` appears again: the sensor was restarted.

## Please note

- An attacker decides what `args`, `path` and `chain` contain, including control characters. JSON writes them as `\u001b` and so on; remove them before showing the text in a terminal, as [alerts.jq](alerts.jq) does.
- `args` can contain passwords and tokens. Limit who can read the output.
