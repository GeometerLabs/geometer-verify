#!/bin/bash
# Generates the TEST AMD-shaped certificate chain used by the gateway's `fake-tsm` feature and by the
# checker's `test-roots` feature. TEST ONLY: this is not AMD's chain and nothing may trust it in production.
#
# Shape (what trust-verify-core's x509/amd_chain code insists on):
#   ARK: self-signed RSA root; ASK: RSA, signed by the ARK; VCEK: P-384, signed by the ASK.
#   Every certificate signature is RSASSA-PSS, SHA-384, MGF1-SHA-384, salt 48 (AMD's exact AlgorithmIdentifier).
#   VCEK extensions: product "Genoa-00", the four SPLs, and the 64-byte hardware id (raw bytes in the extension).
# The ARK and ASK private keys are generated in a temporary directory and thrown away, so nobody can mint
# more certificates under this root. Only the VCEK private key is kept (the fake TSM needs it to sign reports).
# Re-running replaces every file here AND changes the test root fingerprint: commit all of them together.
# The values below must equal the ones in gateway/src/tsm/fake.rs (TCB, chip id).
set -euo pipefail
cd "$(dirname "$0")"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
PSS=(-sha384 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:48 -sigopt rsa_mgf1_md:sha384)
V=(-not_before 20260101000000Z -not_after 21251231235959Z) # fixed dates, so a clock set to any 2026 day passes
CHIP=$(printf 'a5%.0s' $(seq 1 64)) # 64 bytes, every byte 0xa5
BL=10; TEE=0; SNP=27; UCODE=88       # reported TCB used by the fake report

openssl genrsa -out "$T/ark.key" 3072 2>/dev/null
openssl req -new -x509 -key "$T/ark.key" -subj "/CN=ARK-TEST-Genoa (NOT AMD)/O=Geometer Trust test fixtures" "${V[@]}" "${PSS[@]}" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:1" -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$T/ark.pem"

openssl genrsa -out "$T/ask.key" 3072 2>/dev/null
openssl req -new -key "$T/ask.key" -subj "/CN=SEV-TEST-Genoa (NOT AMD)/O=Geometer Trust test fixtures" -out "$T/ask.csr"
printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' > "$T/ask.ext"
openssl x509 -req -in "$T/ask.csr" -CA "$T/ark.pem" -CAkey "$T/ark.key" -CAcreateserial "${V[@]}" "${PSS[@]}" -extfile "$T/ask.ext" -out "$T/ask.pem" 2>/dev/null

openssl ecparam -name secp384r1 -genkey -noout -out "$T/vcek.ec.key"
# The raw 48-byte P-384 private scalar (SEC1 DER: 8 header bytes, then the scalar), for p384::SigningKey::from_slice.
openssl ec -in "$T/vcek.ec.key" -outform DER 2>/dev/null | tail -c +9 | head -c 48 > vcek.secret
openssl req -new -key "$T/vcek.ec.key" -subj "/CN=SEV-VCEK-TEST (NOT AMD)/O=Geometer Trust test fixtures" -out "$T/vcek.csr"
cat > "$T/vcek.ext" <<X
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
1.3.6.1.4.1.3704.1.2=ASN1:IA5STRING:Genoa-00
1.3.6.1.4.1.3704.1.3.1=ASN1:INTEGER:$BL
1.3.6.1.4.1.3704.1.3.2=ASN1:INTEGER:$TEE
1.3.6.1.4.1.3704.1.3.3=ASN1:INTEGER:$SNP
1.3.6.1.4.1.3704.1.3.8=ASN1:INTEGER:$UCODE
1.3.6.1.4.1.3704.1.4=DER:$CHIP
X
openssl x509 -req -in "$T/vcek.csr" -CA "$T/ask.pem" -CAkey "$T/ask.key" -CAcreateserial "${V[@]}" "${PSS[@]}" -extfile "$T/vcek.ext" -out "$T/vcek.pem" 2>/dev/null

openssl x509 -in "$T/ark.pem" -outform DER -out ark.der
openssl x509 -in "$T/ask.pem" -outform DER -out ask.der
openssl x509 -in "$T/vcek.pem" -outform DER -out vcek.der
# Same file shape as AMD KDS `cert_chain`: the ASK, then the ARK.
cat "$T/ask.pem" "$T/ark.pem" > cert_chain.pem
echo "test ARK sha256: $(openssl dgst -sha256 -r ark.der | cut -d' ' -f1)"
