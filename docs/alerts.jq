# Alerts for reading in a terminal: docker logs -f mini-edr | jq -rf docs/alerts.jq
# Control characters come from the attacker (arguments, file names) and could change what the terminal shows.
def clean: explode | map(if . < 32 or (. >= 127 and . < 160) or (. >= 8234 and . <= 8238) or (. >= 8294 and . <= 8297) then 63 else . end) | implode;
def color: {critical: "1;31", high: "1;31", medium: "33", low: "36"}[.] // "90";
select(.type == "alert") | walk(if type == "string" then clean else . end)
| "\u001b[90m\(.time[11:19])\u001b[0m \u001b[\(.severity | color)m\(.severity | ascii_upcase | .[0:6] | . + " " * (7 - length))\u001b[0m"
+ (if .rule_author then "Sigma  " else .rule end) + "  \u001b[1m\(.chain)\u001b[0m"
+ (if .attack then "  \u001b[35m\(.attack | join(" "))\u001b[0m" else "" end) + "\n"
+ "                 \(.reason)" + (if .rule_author then "\n                 \u001b[90mrule by: \(.rule_author)\u001b[0m" else "" end)
+ (if .path then "\n                 \u001b[90mfile: \(.path)\u001b[0m" elif .dest then "\n                 \u001b[90mto: \(.dest)\u001b[0m"
   elif .args then "\n                 \u001b[90mcommand: \(.args | join(" ") | .[0:100])\u001b[0m" else "" end)
