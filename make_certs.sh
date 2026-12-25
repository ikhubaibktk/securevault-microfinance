#!/bin/sh
# Creates a local certificate authority and a server certificate. Usage: sh make_certs.sh SERVER_IP
set -e
[ -n "$1" ] || { echo "Usage: sh make_certs.sh SERVER_IP"; exit 1; }
mkdir -p certs && cd certs
umask 077
openssl req -x509 -newkey rsa:3072 -nodes -days 365 -subj "/CN=SecureVault Lab CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout ca.key -out ca.crt
openssl req -newkey rsa:2048 -nodes -subj "/CN=$1" -keyout server.key -out server.csr
printf "subjectAltName=IP:%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n" "$1" > ext.cnf
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 180 -extfile ext.cnf -out server.crt
chmod 644 ca.crt server.crt
