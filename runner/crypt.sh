#!/usr/bin/env bash
# Cifratura ibrida: chiave AES casuale avvolta con RSA-OAEP; payload = base64(len_wrapped(4 byte) | wrapped | iv+cipher)
# uso: crypt.sh enc <pub.pem> < in > out.b64 ; crypt.sh dec <priv.pem> < in.b64 > out
set -euo pipefail
mode=$1; key=$2; tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
if [ "$mode" = enc ]; then
  openssl rand -hex 32 > "$tmp/k"
  openssl rsautl -encrypt -oaep -pubin -inkey "$key" -in "$tmp/k" -out "$tmp/k.enc" 2>/dev/null \
   || openssl pkeyutl -encrypt -pubin -inkey "$key" -pkeyopt rsa_padding_mode:oaep -in "$tmp/k" -out "$tmp/k.enc"
  openssl enc -aes-256-cbc -pbkdf2 -iter 100000 -pass file:"$tmp/k" -out "$tmp/d.enc"
  cat "$tmp/k.enc" "$tmp/d.enc" | base64 -w0
else
  base64 -d > "$tmp/all"
  head -c 384 "$tmp/all" > "$tmp/k.enc"; tail -c +385 "$tmp/all" > "$tmp/d.enc"
  openssl pkeyutl -decrypt -inkey "$key" -pkeyopt rsa_padding_mode:oaep -in "$tmp/k.enc" -out "$tmp/k" 
  openssl enc -d -aes-256-cbc -pbkdf2 -iter 100000 -pass file:"$tmp/k" -in "$tmp/d.enc"
fi
