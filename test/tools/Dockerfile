# Debian with common tools, the tests of Atomic Red Team (MIT) and the Falco event-generator (Apache-2.0).
# Used by test/attack_tools.py, always without network.
FROM falcosecurity/event-generator:0.13.0 AS falco
FROM debian:13-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-yaml ca-certificates git curl wget \
      netcat-openbsd ncat nmap tcpdump gcc libc6-dev make sudo cron at openssh-client openssh-server zip unzip gpg gpg-agent xxd bzip2 xz-utils \
      iproute2 iptables net-tools dnsutils procps psmisc kmod acl attr e2fsprogs rsyslog systemd openssl perl ruby busybox socat rsync file login passwd \
      ed iputils-ping telnet sshpass 7zip ccrypt wireguard-tools bsdutils lastlog2 systemd-sysv ufw jq python3-requests python3-pip ldap-utils \
      libcap2-bin tshark traceroute whois ftp tftp-hpa ltrace strace gdb auditd inotify-tools pciutils usbutils dmidecode lsof \
 && rm -rf /var/lib/apt/lists/*
ARG COMMIT=a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6
RUN git init -q /root/AtomicRedTeam && cd /root/AtomicRedTeam && git fetch -q --depth 1 https://github.com/redcanaryco/atomic-red-team $COMMIT && git checkout -q FETCH_HEAD && rm -rf .git
COPY --from=falco /bin/event-generator /bin/
# The process that stands for a web service with a hole.
RUN cp /usr/bin/python3 /usr/bin/apache2
COPY atomic.py service.py /
