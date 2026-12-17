#!/usr/bin/env bash
# Gira sul runner. NON stampa MAI indirizzi: solo conteggi. Nessun set -x.
# env: PAYLOAD (cifrato), INPUT_PRIV (PEM, da Secrets), RESULT_PUB (PEM), CHECKER (default check-if-email-exists), OUT (file cifrato di uscita), RATE_MS
set +x; set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); CHECKER=${CHECKER:-check-if-email-exists}; RATE_MS=${RATE_MS:-2000}
w=$(mktemp -d); chmod 700 "$w"; trap 'rm -rf "$w"' EXIT
printf '%s' "$INPUT_PRIV" > "$w/ip.pem"; printf '%s' "$RESULT_PUB" > "$w/rp.pem"; chmod 600 "$w"/*.pem
printf '%s' "$PAYLOAD" | "$HERE/crypt.sh" dec "$w/ip.pem" > "$w/in.txt" 2>/dev/null || { echo "::error::decifratura fallita"; exit 1; }
# difesa in profondità: maschera ogni indirizzo nei log prima di toccarlo
while IFS= read -r a; do [ -n "$a" ] && echo "::add-mask::$a"; done < "$w/in.txt"
total=$(grep -c '@' "$w/in.txt"); [ "$total" -gt 0 ] || { echo "::error::lista vuota"; exit 1; }
[ "$total" -le 300 ] || { echo "::error::max 300 per lotto"; exit 1; }
: > "$w/res.jsonl"; n=0
while IFS= read -r a; do
  [ -z "$a" ] && continue; n=$((n+1))
  out=$("$CHECKER" --from-email noreply@gmail.com "$a" 2>"$w/err.txt"); rc=$?
  echo "$rc:${#out}" >> "$w/diag.txt"
  if [ -z "$out" ]; then jq -nc --arg e "$a" '{e:$e,r:"unknown"}' >> "$w/res.jsonl"
  else printf '%s' "$out" | jq -c --arg e "$a" '{e:$e, r:(.is_reachable // "unknown"), mx:(.mx.accepts_mail // null), catchall:(.smtp.is_catch_all // null), deliv:(.smtp.is_deliverable // null)}' >> "$w/res.jsonl" 2>/dev/null \
    || jq -nc --arg e "$a" '{e:$e,r:"unknown"}' >> "$w/res.jsonl"; fi
  [ -n "${DIAG:-}" ] && [ "$n" -eq 1 ] && { printf '%s' "$out" | jq -c 'keys' 2>/dev/null | head -c 300; echo; sed 's/[A-Za-z0-9._%+-]*@[A-Za-z0-9.-]*/<addr>/g' "$w/err.txt" | head -c 300; echo; }
  sleep "$(awk "BEGIN{print $RATE_MS/1000}")"
done < "$w/in.txt"
"$HERE/crypt.sh" enc "$w/rp.pem" < "$w/res.jsonl" > "${OUT:-results.enc}"
# SOLO conteggi
[ -f "$w/diag.txt" ] && echo "diag(rc:len)=$(sort "$w/diag.txt" | uniq -c | tr "\n" " ")"; echo "totale=$n"; for c in safe risky invalid unknown; do echo "$c=$(jq -r 'select(.r=="'$c'")|1' "$w/res.jsonl" | wc -l)"; done
