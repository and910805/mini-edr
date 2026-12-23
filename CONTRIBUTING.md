# Contributing

Issues and pull requests are welcome, in Chinese or English. 歡迎以中文或英文提出 issue 與 pull request。

## Build and test

Only Docker is needed. The build runs gofmt, go vet and the unit tests.

```sh
docker compose build
python3 test/e2e.py ../cve-repro-2026   # about a minute; needs https://github.com/and910805/cve-repro-2026
python3 test/respond.py                 # pausing and releasing, about a minute; not while other containers run, it could pause them
python3 test/update.py                  # after changes to update.sh, the compose files or the Dockerfile, about two minutes; needs Linux or WSL
python3 test/kernels.py                 # after changes below bpf/ or in main.go: 13 kernels in virtual machines, about four minutes
python3 test/bench.py                   # cost of the sensor on this computer
python3 test/attack_tools.py run        # Falco event-generator, Atomic Red Team and normal programs; --compare adds Falco and Tracee
```

To work with Go outside Docker, create the eBPF object file first:

```sh
docker build --target bpf-object -o bpf .
go test ./...
```

## Changing a rule

1. Add the case to `rules_test.go`: the attack, a variation of it, and a normal program that must stay quiet.
2. Update `docs/rules.md` and `docs/rules.en.md`. A test checks that every rule is described in both.
3. Do not write a rule that fits only one lab or one proof of concept. Some labs in `test/coverage.py` and half of the tests from Atomic Red Team in `test/attack_tools.py` are held out for this reason: their results are counted, but nobody looks at the events.

A report of a false positive is most useful with the whole alert (one line of JSON, with secrets removed) and the name of the image.

## Changing the output

`docs/events.md` describes the format. New fields are fine. Renaming or removing a field, or changing its meaning, needs a higher `schema` number in `output.go`.

## Licence

Contributions are accepted under the [MIT licence](LICENSE). The Sigma rules below `sigma/` are unmodified copies; please send changes to them to [SigmaHQ](https://github.com/SigmaHQ/sigma).
