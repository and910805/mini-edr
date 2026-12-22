package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// MITRE ATT&CK techniques of the own rules. EDR-007 has none: a temporary file alone is no technique.
var attackByRule = map[string][]string{
	"EDR-001": {"T1059.004"},
	"EDR-002": {"T1059.004", "T1190"},
	"EDR-005": {"T1505.003"},
	"EDR-006": {"T1105"},
	"EDR-009": {"T1071"},
	"EDR-010": {"T1505.003", "T1190"},
	"EDR-011": {"T1190", "T1499.004"},
	"EDR-013": {"T1059"},
	"EDR-015": {"T1620"},
	"EDR-018": {"T1548.001"},
	"EDR-019": {"T1055.008"},
	"EDR-020": {"T1040"},
	"EDR-028": {"T1082"},
}

// The own rules are EDR-001 to EDR-029, see docs/rules.md.
const ownRules = 29

func isOwnRule(name string) bool {
	n, err := strconv.Atoi(strings.TrimPrefix(name, "EDR-"))
	return err == nil && n >= 1 && n <= ownRules && name == fmt.Sprintf("EDR-%03d", n)
}

type technique struct {
	path *regexp.Regexp
	id   string
}

func techniques(pairs ...string) (out []technique) {
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, technique{regexp.MustCompile(pairs[i]), pairs[i+1]})
	}
	return out
}

// The first pattern that fits decides.
var attackByPath = map[string][]technique{
	"EDR-004": techniques(`^/etc/.*cron|/spool/cron|^/etc/periodic/`, "T1053.003", `/systemd/`, "T1543.002", `init\.d/|rc\.local$|inittab$`, "T1037.004", `/\.ssh/`, "T1098.004",
		`^/etc/ld\.so`, "T1574.006", `^/etc/sudoers`, "T1548.003", `/pam\.d/`, "T1556.003", `/udev/`, "T1546.017", `/autostart/`, "T1547.013",
		`/etc/g?(passwd|shadow|group)$`, "T1098", `profile|/etc/.*bashrc$|/\.\w+rc$|bash_login$|zshenv$|/environment$`, "T1546.004",
		`^/etc/(audit|audisp|libaudit|rsyslog|syslog|logrotate|selinux|apparmor)`, "T1685", `^/etc/(iptables|nftables|ufw|firewalld)`, "T1686", `^/etc/ssh`, "T1556",
		`^/etc/mod(probe|ules)`, "T1547.006", `/ssl/certs|/pki/|ca-certificates`, "T1553.004", `^/dev/`, "T1564", `^/etc/`, "T1565.001", ``, "T1554"),
	"EDR-012": techniques(`shadow`, "T1003.008", `/environ$`, "T1552", `/token$`, "T1528", `/\.ssh/`, "T1552.004", `history$`, "T1552.003", `kcore$`, "T1003.007", ``, "T1552.001"),
	"EDR-016": techniques(`/mem$`, "T1055.009", ``, "T1611"),
}

func attack(rule string, p *Proc, e Event) []string {
	if ids := attackByRule[rule]; ids != nil {
		return ids
	}
	file := e.Path
	if rule == "EDR-012" && e.Type == evRename {
		file = e.From
	}
	for _, t := range attackByPath[rule] {
		if t.path.MatchString(file) {
			return []string{t.id}
		}
	}
	switch rule {
	case "EDR-003":
		switch p.Image {
		case "id", "whoami":
			return []string{"T1033"}
		case "netstat", "ss":
			return []string{"T1049"}
		case "ifconfig", "ip", "arp":
			return []string{"T1016"}
		}
		return []string{"T1082"}
	case "EDR-008":
		if shells[p.Image] {
			return []string{"T1059.004"}
		}
		return []string{"T1105"}
	case "EDR-014":
		if a, _ := hiddenIPv4(e.Dest.Addr()); metadata[a] {
			return []string{"T1552.005"}
		}
		return []string{"T1190"}
	}
	return nil
}

// sigmaAttack takes the techniques from the tags of a Sigma rule, like "attack.t1059.004".
func sigmaAttack(tags []string) (out []string) {
	for _, t := range tags {
		if id, ok := strings.CutPrefix(strings.ToLower(t), "attack.t"); ok {
			out = append(out, "T"+id)
		}
	}
	return out
}
