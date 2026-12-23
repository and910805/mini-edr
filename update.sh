#!/bin/sh
# Installs a release of mini-edr, or replaces one that was started with docker compose. See docs/update.md.
#
#   ./update.sh             the newest release, if it is newer than the running one
#   ./update.sh 0.4.0       this release
#   ./update.sh --check     only say whether there is a newer one (then the exit code is 10)
#   ./update.sh --verify 0.4.0    only check where its image comes from
#
# Nothing is changed before the origin is proven: the image must have been built by the release workflow of
# this project, from the commit that the files here come from. If the new version does not start, the old one is
# put back. Needs git, curl and the right to use Docker, and a git clone of the project.
set -eu
export MSYS_NO_PATHCONV=1 # Git Bash on Windows would change /mini-edr

project=and910805/mini-edr
source=https://github.com/$project
image=ghcr.io/$project
cosign=ghcr.io/sigstore/cosign/cosign@sha256:14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d # v3.1.7

say() { printf '%s\n' "$*"; }
fail() {
	printf 'update.sh: %s\n' "$*" >&2
	exit 1
}

is_version() { printf '%s\n' "$1" | grep -Eqx '[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}'; }

# GitHub answers with a redirect to the page of the newest release.
newest() {
	page=$(curl -fsS --proto '=https' --max-time 30 -I -o /dev/null -w '%{redirect_url}' "$source/releases/latest") || fail "GitHub does not answer"
	version=${page##*/releases/tag/v}
	is_version "$version" || fail "GitHub did not name a release"
	say "$version"
}

# newer A B: is A a later version than B?
newer() {
	[ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)" = "$1" ]
}

# verify VERSION: sets digest, tag and commit, or ends the script.
verify() {
	git fetch -q --no-tags "$source" "refs/tags/v$1" || fail "version $1 was not found at $source"
	tag=$(git rev-parse FETCH_HEAD) commit=$(git rev-parse 'FETCH_HEAD^{commit}')
	say "getting $image:$1"
	digest=$(docker pull "$image:$1" | sed -n 's/^Digest: //p') || true
	[ -n "$digest" ] || fail "there is no image of version $1 at $image"
	docker image inspect "$cosign" > /dev/null 2>&1 || docker pull -q "$cosign" > /dev/null || fail "cannot get cosign, which checks the origin"
	if ! seen=$(docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp -e HOME=/tmp "$cosign" \
		verify-attestation --type slsaprovenance1 \
		--certificate-oidc-issuer https://token.actions.githubusercontent.com \
		--certificate-identity "https://github.com/$project/.github/workflows/release.yml@refs/tags/v$1" \
		--certificate-github-workflow-sha "$commit" \
		"$image@$digest" 2>&1 > /dev/null); then
		printf '%s\n' "$seen" >&2
		fail "NOT INSTALLED: nothing proves that the image of version $1 was built by $source from commit $commit"
	fi
	say "origin verified: $image:$1 ($digest) was built by $source from commit $commit"
}

# label NAME: what compose has written on the container.
label() { docker inspect -f "{{index .Config.Labels \"com.docker.compose.project$1\"}}" mini-edr; }

# The output of compose goes into a file: when it is written to a pipe that is closed, compose stops half way.
start() {
	docker compose up -d --no-build --force-recreate > "$work/compose" 2>&1 || {
		cat "$work/compose" >&2
		return 1
	}
}

# started waits until the sensor of version $1 watches, and it and the console keep running.
started() {
	n=0
	until ready=$(docker logs mini-edr 2> /dev/null | grep '"type":"ready"'); do
		n=$((n + 1))
		[ "$n" -le 60 ] || return 1
		[ "$(docker inspect -f '{{.RestartCount}}' mini-edr 2> /dev/null)" = 0 ] || return 1
		sleep 1
	done
	case $ready in
	*"\"version\":\"$1\""*) ;;
	*) return 1 ;;
	esac
	sleep 3
	for s in $(docker compose config --services | grep -x -e mini-edr -e console); do # not what "docker compose run" has left
		c=$(docker ps -aq --filter "label=com.docker.compose.project=$(label '')" --filter "label=com.docker.compose.service=$s" --filter label=com.docker.compose.oneoff=False)
		[ "$(docker inspect -f '{{.State.Status}} {{.RestartCount}}' "$c")" = "running 0" ] || return 1
	done
}

# same_settings ends the script if the console has settings that are not in the files here: they came from the
# environment or from another file, and the new console would not get them.
same_settings() {
	plain() { sed 's/\\u0026/\&/g; s/\\u003c/</g; s/\\u003e/>/g'; }
	docker compose config --services | grep -qx console || return 0
	files=$(docker compose config --format json | plain | sed 's/\$\$/$/g') other=''
	now=$(docker inspect -f '{{range .Config.Env}}{{json .}}{{println}}{{end}}' mini-edr-console 2> /dev/null | plain | sed -n 's/^"\(MINI_EDR_[A-Z_]*\)=/"\1": "/p') || true
	while IFS= read -r line; do
		case $files in
		*"$line"*) ;;
		*) name=${line#?} && other="$other ${name%%\"*}" ;;
		esac
	done <<- END
		$now
	END
	[ -z "$other" ] || fail "the console runs with values that are not in the file .env, and would lose them:$other. Write them into .env first"
}

# put_back undoes what was done so far. It runs when the script ends before "installed" is set.
put_back() {
	code=$?
	trap - EXIT
	trap '' INT TERM HUP
	if [ -n "$installed" ]; then
		rm -rf "$work"
		exit "$code"
	fi
	set +e
	say "putting back what was here before" >&2
	git checkout -q -f "$from" -- && { [ -z "$saved" ] || git stash apply -q "$saved"; } && rm -f .env.new &&
		if [ -e "$work/env" ]; then cat "$work/env" > .env; else rm -f .env; fi || fail "could not put the files back; see $work"
	if [ -n "$replaced" ] && [ -z "$have" ]; then
		docker compose down > /dev/null 2>&1
	elif [ -n "$replaced" ]; then
		# The second try names the image itself: its name may have come from the environment, or belong to another build by now.
		{ start && started "$have"; } || { export MINI_EDR_IMAGE="$old" && start && started "$have"; } || fail "version $have did not start again; see: docker logs mini-edr"
	fi
	rm -rf "$work"
	fail "version $new was not installed; ${have:+version }${have:-nothing} is running"
}

main() {
	cd "$(dirname "$0")"
	only='' new=''
	case ${1:-} in
	--check | --verify) only=$1 && shift ;;
	-*) sed -n '2,/^set/s/^# \{0,1\}//p' "$0" && exit 2 ;;
	esac
	[ $# -le 1 ] || fail "too many arguments"
	new=${1:-} && new=${new#v}
	[ -z "$new" ] || is_version "$new" || fail "\"$new\" is not a version such as 0.4.0"
	[ "$only" != --check ] || [ -z "$new" ] || fail "--check takes no version"
	for tool in git curl docker; do command -v "$tool" > /dev/null || fail "$tool is needed"; done

	if [ "$only" = --verify ]; then
		[ -n "$new" ] || fail "--verify wants a version"
		verify "$new"
		exit
	fi

	found=$(docker ps -aq --filter 'name=^mini-edr$') || fail "Docker does not answer"
	have=$(docker exec mini-edr /mini-edr -version 2> /dev/null | cut -d ' ' -f 2) || true
	[ -n "$have" ] || [ -z "$found$only" ] || fail "the container mini-edr is not running"
	if [ -z "$only" ]; then
		prefix=$(git rev-parse --show-prefix) || fail "git cannot use this folder"
		[ -z "$prefix" ] || fail "this folder is a part of another git repository, whose files the update would replace"
	fi
	if [ -z "$new" ]; then
		new=$(newest)
		if is_version "$have" && ! newer "$new" "$have"; then
			say "mini-edr $have is up to date"
			exit
		fi
		if [ -n "$only" ]; then
			say "mini-edr $new is available, this is $have: $source/releases/tag/v$new"
			exit 10
		fi
	fi

	# Compose must read the files here and .env, whatever it is told in this shell.
	unset MINI_EDR_IMAGE COMPOSE_FILE COMPOSE_PATH_SEPARATOR COMPOSE_PROJECT_NAME COMPOSE_PROFILES COMPOSE_ENV_FILES COMPOSE_DISABLE_ENV_FILE
	if [ -n "$have" ]; then
		# The same compose files and project as before.
		COMPOSE_PROJECT_NAME=$(label '') COMPOSE_FILE=$(label .config_files) COMPOSE_PATH_SEPARATOR=,
		export COMPOSE_PROJECT_NAME COMPOSE_FILE COMPOSE_PATH_SEPARATOR
		[ -n "$COMPOSE_FILE" ] || fail "the container mini-edr was not started with docker compose"
		folder=$(label .working_dir)
		[ "$(cd "$folder" 2> /dev/null && pwd -P)" = "$(pwd -P)" ] || fail "the container mini-edr was started from $folder; use the update.sh there"
	fi
	docker compose config -q || fail "docker compose cannot read its files"
	if [ -n "$have" ]; then
		same_settings
	elif [ -n "$(docker compose ps -aq)" ]; then
		fail "there are containers of this project without the sensor. Remove them first with: docker compose down"
	fi
	[ ! -e .env ] || [ -w .env ] || fail "this user cannot write the file .env"

	from=$(git symbolic-ref -q --short HEAD || git rev-parse HEAD)
	[ -z "$(git ls-files -u)" ] || fail "there are unresolved conflicts in this folder; see: git status"
	git diff --cached --quiet || fail "there are staged changes. Unstage them, which keeps them, with: git reset"
	! git ls-files -v | grep -q '^[[:lower:]]' || fail "git was told to ignore changes to some files (small letters in: git ls-files -v), and they would be lost. Undo that with: git update-index --no-assume-unchanged FILE"
	own=$(git status --porcelain -- '*.go' go.mod go.sum bpf sigma web Dockerfile)
	[ -z "$own" ] || fail "you have changed the program or its rules, and the ready-made image does not contain that. Build it yourself, see docs/update.md:
$own"
	git fetch -q --no-tags "$source" refs/heads/main || fail "GitHub does not answer"
	[ -z "$(git rev-list -n 1 HEAD --not FETCH_HEAD $(git tag -l "v$have"))" ] || fail "this folder has commits of its own, which the update would leave out"

	verify "$new"

	work=$(git rev-parse --absolute-git-dir)/mini-edr-update
	mkdir "$work" 2> /dev/null || fail "another update is running, or one was interrupted: look at $work, then remove it"
	trap 'rm -rf "$work"' EXIT
	trap 'exit 1' INT TERM HUP
	[ "$(docker exec mini-edr /mini-edr -version 2> /dev/null | cut -d ' ' -f 2)" = "$have" ] || fail "another update has just ended"
	old=$(docker inspect -f '{{.Image}}' mini-edr 2> /dev/null) || true
	saved=$(git stash create) installed='' replaced=''
	printf 'before: %s\nlocal changes: %s\n' "$from" "${saved:-none}" > "$work/files"
	[ ! -e .env ] || cp -p .env "$work/env"
	trap put_back EXIT
	trap '' PIPE # "update.sh | tee file": Ctrl-C ends tee too
	# Ctrl-C and a lost connection reach all programs in the terminal. In a session of its own, compose finishes what
	# it has begun; otherwise the sensor could stay stopped.
	if command -v setsid > /dev/null; then docker() { setsid docker "$@"; }; fi

	git update-ref "refs/tags/v$new" "$tag"
	git checkout -q -m "$commit" # -m keeps local changes, such as options in compose.yaml
	[ -z "$(git ls-files -u)" ] || fail "your changes to $(git diff --name-only --diff-filter=U | tr '\n' ' ')do not fit version $new. Install it by hand: $source/releases/tag/v$new"
	[ ! -e .env ] || cp -p .env .env.new
	{
		[ ! -e .env ] || LC_ALL=C grep -v '^MINI_EDR_IMAGE=' .env || true
		say "MINI_EDR_IMAGE=$image@$digest"
	} > .env.new
	cat .env.new > .env # keeps a link, the owner and the rights
	rm .env.new

	docker compose config | grep -qF "image: $image@$digest" || fail "docker compose would not use the image that was checked; look for \"image:\" in its files"

	say "starting version $new" || true
	replaced=1
	start || fail "docker compose did not start version $new"
	started "$new" || {
		docker logs --tail 5 mini-edr >&2
		fail "version $new does not run"
	}
	installed=1
	say "mini-edr $new is running (before: ${have:-none}). What is new: $source/releases/tag/v$new" || true
}

main "$@" # at the end, because the update replaces this file while it runs
