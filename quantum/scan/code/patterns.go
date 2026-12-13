// Package code implements pattern-based source scanners for Python, JavaScript,
// TypeScript, Java, and C# files, emitting inferred-confidence findings classified
// against the algorithm catalogue.
package code

import (
	"bufio"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/scan/catalogue"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/model"
)

type patternRule struct {
	re        *regexp.Regexp
	algID     string
	name      string
	assetType model.AssetType
	symbol    string
	detail    string
}

var pythonRules = []patternRule{
	{regexp.MustCompile(`hashlib\.md5\b|hashes\.MD5\b`), "hash/md5", "MD5", model.AssetAlgorithm, "python.md5", "Python MD5 usage"},
	{regexp.MustCompile(`hashlib\.sha1\b|hashes\.SHA1\b`), "hash/sha1", "SHA-1", model.AssetAlgorithm, "python.sha1", "Python SHA-1 usage"},
	{regexp.MustCompile(`hashlib\.sha256\b|hashes\.SHA256\b`), "hash/sha256", "SHA-256", model.AssetAlgorithm, "python.sha256", "Python SHA-256 usage"},
	{regexp.MustCompile(`hashlib\.sha384\b|hashes\.SHA384\b`), "hash/sha384", "SHA-384", model.AssetAlgorithm, "python.sha384", "Python SHA-384 usage"},
	{regexp.MustCompile(`hashlib\.sha512\b|hashes\.SHA512\b`), "hash/sha512", "SHA-512", model.AssetAlgorithm, "python.sha512", "Python SHA-512 usage"},
	{regexp.MustCompile(`ec\.SECP256R1\b`), "sig/ecdsa-p256", "ECDSA-P256", model.AssetAlgorithm, "cryptography.ec.SECP256R1", "Python EC P-256"},
	{regexp.MustCompile(`ec\.SECP384R1\b`), "sig/ecdsa-p384", "ECDSA-P384", model.AssetAlgorithm, "cryptography.ec.SECP384R1", "Python EC P-384"},
	{regexp.MustCompile(`ec\.SECP521R1\b`), "sig/ecdsa-p521", "ECDSA-P521", model.AssetAlgorithm, "cryptography.ec.SECP521R1", "Python EC P-521"},
	{regexp.MustCompile(`Ed25519PrivateKey|ed25519\.`), "sig/ed25519", "Ed25519", model.AssetAlgorithm, "cryptography.ed25519", "Python Ed25519"},
	{regexp.MustCompile(`X25519PrivateKey|x25519\.`), "kex/x25519", "X25519", model.AssetAlgorithm, "cryptography.x25519", "Python X25519"},
	{regexp.MustCompile(`Crypto\.PublicKey\.DSA\b|dsa\.generate_private_key\b`), "sig/dsa", "DSA", model.AssetAlgorithm, "python.dsa", "Python DSA"},
	{regexp.MustCompile(`Crypto\.Cipher\.DES3\b|algorithms\.TripleDES\b`), "sym/3des", "3DES", model.AssetAlgorithm, "python.3des", "Python 3DES"},
	{regexp.MustCompile(`Crypto\.Cipher\.ARC4\b|algorithms\.ARC4\b`), "sym/rc4", "RC4", model.AssetAlgorithm, "python.rc4", "Python RC4"},
	{regexp.MustCompile(`ssl\.PROTOCOL_TLSv1\b|TLSVersion\.TLSv1\b`), "proto/tls-1.0", "TLS 1.0", model.AssetProtocol, "ssl.TLSv1", "Python TLS 1.0"},
	{regexp.MustCompile(`ssl\.PROTOCOL_TLSv1_1\b|TLSVersion\.TLSv1_1\b`), "proto/tls-1.1", "TLS 1.1", model.AssetProtocol, "ssl.TLSv1_1", "Python TLS 1.1"},
	{regexp.MustCompile(`ssl\.PROTOCOL_TLSv1_2\b|TLSVersion\.TLSv1_2\b`), "proto/tls-1.2", "TLS 1.2", model.AssetProtocol, "ssl.TLSv1_2", "Python TLS 1.2"},
	{regexp.MustCompile(`TLSVersion\.TLSv1_3\b`), "proto/tls-1.3", "TLS 1.3", model.AssetProtocol, "ssl.TLSv1_3", "Python TLS 1.3"},
}

var pyRSABitsRe = regexp.MustCompile(`(?:rsa\.generate_private_key|RSA\.generate)\([^)]*(?:key_size\s*=\s*|,\s*|\()(\d{3,4})`)
var pyRSAGenericRe = regexp.MustCompile(`Crypto\.PublicKey\.RSA\b|rsa\.generate_private_key\b`)

var jsRules = []patternRule{
	{regexp.MustCompile(`createHash\(\s*['"]md5['"]\s*\)`), "hash/md5", "MD5", model.AssetAlgorithm, "crypto.createHash(md5)", "Node.js MD5 hash"},
	{regexp.MustCompile(`createHash\(\s*['"]sha1['"]\s*\)`), "hash/sha1", "SHA-1", model.AssetAlgorithm, "crypto.createHash(sha1)", "Node.js SHA-1 hash"},
	{regexp.MustCompile(`createHash\(\s*['"]sha256['"]\s*\)`), "hash/sha256", "SHA-256", model.AssetAlgorithm, "crypto.createHash(sha256)", "Node.js SHA-256 hash"},
	{regexp.MustCompile(`createHash\(\s*['"]sha384['"]\s*\)`), "hash/sha384", "SHA-384", model.AssetAlgorithm, "crypto.createHash(sha384)", "Node.js SHA-384 hash"},
	{regexp.MustCompile(`createHash\(\s*['"]sha512['"]\s*\)`), "hash/sha512", "SHA-512", model.AssetAlgorithm, "crypto.createHash(sha512)", "Node.js SHA-512 hash"},
	{regexp.MustCompile(`generateKeyPair(?:Sync)?\(\s*['"]rsa['"]`), "sig/rsa-2048", "RSA", model.AssetAlgorithm, "crypto.generateKeyPair(rsa)", "Node.js RSA key generation"},
	{regexp.MustCompile(`generateKeyPair(?:Sync)?\(\s*['"]ec['"]`), "sig/ecdsa-p256", "ECDSA", model.AssetAlgorithm, "crypto.generateKeyPair(ec)", "Node.js EC key generation"},
	{regexp.MustCompile(`generateKeyPair(?:Sync)?\(\s*['"]ed25519['"]`), "sig/ed25519", "Ed25519", model.AssetAlgorithm, "crypto.generateKeyPair(ed25519)", "Node.js Ed25519 key generation"},
	{regexp.MustCompile(`generateKeyPair(?:Sync)?\(\s*['"]x25519['"]`), "kex/x25519", "X25519", model.AssetAlgorithm, "crypto.generateKeyPair(x25519)", "Node.js X25519 key generation"},
	{regexp.MustCompile(`['"](RS256|PS256)['"]`), "sig/rsa-2048", "RS256", model.AssetAlgorithm, "jwt.RS256", "JWT RSA signature"},
	{regexp.MustCompile(`['"](RS384|PS384)['"]`), "sig/rsa-3072", "RS384", model.AssetAlgorithm, "jwt.RS384", "JWT RSA-384 signature"},
	{regexp.MustCompile(`['"](RS512|PS512)['"]`), "sig/rsa-4096", "RS512", model.AssetAlgorithm, "jwt.RS512", "JWT RSA-512 signature"},
	{regexp.MustCompile(`['"]ES256['"]`), "sig/ecdsa-p256", "ES256", model.AssetAlgorithm, "jwt.ES256", "JWT ECDSA P-256 signature"},
	{regexp.MustCompile(`['"]ES384['"]`), "sig/ecdsa-p384", "ES384", model.AssetAlgorithm, "jwt.ES384", "JWT ECDSA P-384 signature"},
	{regexp.MustCompile(`['"]ES512['"]`), "sig/ecdsa-p521", "ES512", model.AssetAlgorithm, "jwt.ES512", "JWT ECDSA P-521 signature"},
	{regexp.MustCompile(`['"]EdDSA['"]`), "sig/ed25519", "EdDSA", model.AssetAlgorithm, "jwt.EdDSA", "JWT EdDSA signature"},
}

var jsTLSFieldRe = regexp.MustCompile(`(?:ecdhCurve|minVersion|maxVersion)\s*:\s*['"]([^'"]+)['"]`)

var javaRules = []patternRule{
	{regexp.MustCompile(`KeyPairGenerator\.getInstance\(\s*"RSA"\s*\)`), "sig/rsa-2048", "RSA", model.AssetAlgorithm, "KeyPairGenerator(RSA)", "Java RSA key pair generator"},
	{regexp.MustCompile(`KeyPairGenerator\.getInstance\(\s*"EC"\s*\)`), "sig/ecdsa-p256", "ECDSA", model.AssetAlgorithm, "KeyPairGenerator(EC)", "Java EC key pair generator"},
	{regexp.MustCompile(`KeyPairGenerator\.getInstance\(\s*"DSA"\s*\)`), "sig/dsa", "DSA", model.AssetAlgorithm, "KeyPairGenerator(DSA)", "Java DSA key pair generator"},
	{regexp.MustCompile(`KeyPairGenerator\.getInstance\(\s*"Ed25519"\s*\)`), "sig/ed25519", "Ed25519", model.AssetAlgorithm, "KeyPairGenerator(Ed25519)", "Java Ed25519 key pair generator"},
	{regexp.MustCompile(`KeyPairGenerator\.getInstance\(\s*"ML-DSA[^"]*"\s*\)`), "sig/ml-dsa-65", "ML-DSA", model.AssetAlgorithm, "KeyPairGenerator(ML-DSA)", "Java ML-DSA key pair generator"},
	{regexp.MustCompile(`KeyPairGenerator\.getInstance\(\s*"ML-KEM[^"]*"\s*\)`), "kem/ml-kem-768", "ML-KEM", model.AssetAlgorithm, "KeyPairGenerator(ML-KEM)", "Java ML-KEM key pair generator"},
	{regexp.MustCompile(`MessageDigest\.getInstance\(\s*"MD5"\s*\)`), "hash/md5", "MD5", model.AssetAlgorithm, "MessageDigest(MD5)", "Java MD5 digest"},
	{regexp.MustCompile(`MessageDigest\.getInstance\(\s*"SHA-?1"\s*\)`), "hash/sha1", "SHA-1", model.AssetAlgorithm, "MessageDigest(SHA-1)", "Java SHA-1 digest"},
	{regexp.MustCompile(`MessageDigest\.getInstance\(\s*"SHA-256"\s*\)`), "hash/sha256", "SHA-256", model.AssetAlgorithm, "MessageDigest(SHA-256)", "Java SHA-256 digest"},
	{regexp.MustCompile(`MessageDigest\.getInstance\(\s*"SHA-384"\s*\)`), "hash/sha384", "SHA-384", model.AssetAlgorithm, "MessageDigest(SHA-384)", "Java SHA-384 digest"},
	{regexp.MustCompile(`MessageDigest\.getInstance\(\s*"SHA-512"\s*\)`), "hash/sha512", "SHA-512", model.AssetAlgorithm, "MessageDigest(SHA-512)", "Java SHA-512 digest"},
	{regexp.MustCompile(`Cipher\.getInstance\(\s*"DESede[^"]*"\s*\)`), "sym/3des", "3DES", model.AssetAlgorithm, "Cipher(DESede)", "Java 3DES cipher"},
	{regexp.MustCompile(`Cipher\.getInstance\(\s*"(?:RC4|ARCFOUR)[^"]*"\s*\)`), "sym/rc4", "RC4", model.AssetAlgorithm, "Cipher(RC4)", "Java RC4 cipher"},
	{regexp.MustCompile(`SSLContext\.getInstance\(\s*"TLSv1"\s*\)`), "proto/tls-1.0", "TLSv1.0", model.AssetProtocol, "SSLContext(TLSv1)", "Java TLS 1.0"},
	{regexp.MustCompile(`SSLContext\.getInstance\(\s*"TLSv1\.1"\s*\)`), "proto/tls-1.1", "TLSv1.1", model.AssetProtocol, "SSLContext(TLSv1.1)", "Java TLS 1.1"},
	{regexp.MustCompile(`SSLContext\.getInstance\(\s*"TLSv1\.2"\s*\)`), "proto/tls-1.2", "TLSv1.2", model.AssetProtocol, "SSLContext(TLSv1.2)", "Java TLS 1.2"},
	{regexp.MustCompile(`SSLContext\.getInstance\(\s*"TLSv1\.3"\s*\)`), "proto/tls-1.3", "TLSv1.3", model.AssetProtocol, "SSLContext(TLSv1.3)", "Java TLS 1.3"},
}

var csharpRules = []patternRule{
	{regexp.MustCompile(`\bRSACryptoServiceProvider\b|\bRSA\.Create\b`), "sig/rsa-2048", "RSA", model.AssetAlgorithm, "System.Security.Cryptography.RSA", "C# RSA usage"},
	{regexp.MustCompile(`\bECDsa\.Create\b|\bECDsaCng\b`), "sig/ecdsa-p256", "ECDSA", model.AssetAlgorithm, "System.Security.Cryptography.ECDsa", "C# ECDSA usage"},
	{regexp.MustCompile(`\bECDiffieHellman\.Create\b`), "kex/ecdh-p256", "ECDH", model.AssetAlgorithm, "System.Security.Cryptography.ECDiffieHellman", "C# ECDH usage"},
	{regexp.MustCompile(`\bDSACryptoServiceProvider\b|\bDSA\.Create\b`), "sig/dsa", "DSA", model.AssetAlgorithm, "System.Security.Cryptography.DSA", "C# DSA usage"},
	{regexp.MustCompile(`\bMD5\.Create\b|\bMD5CryptoServiceProvider\b`), "hash/md5", "MD5", model.AssetAlgorithm, "System.Security.Cryptography.MD5", "C# MD5 hash"},
	{regexp.MustCompile(`\bSHA1\.Create\b|\bSHA1CryptoServiceProvider\b`), "hash/sha1", "SHA-1", model.AssetAlgorithm, "System.Security.Cryptography.SHA1", "C# SHA-1 hash"},
	{regexp.MustCompile(`\bSHA256\.Create\b`), "hash/sha256", "SHA-256", model.AssetAlgorithm, "System.Security.Cryptography.SHA256", "C# SHA-256 hash"},
	{regexp.MustCompile(`\bSHA384\.Create\b`), "hash/sha384", "SHA-384", model.AssetAlgorithm, "System.Security.Cryptography.SHA384", "C# SHA-384 hash"},
	{regexp.MustCompile(`\bSHA512\.Create\b`), "hash/sha512", "SHA-512", model.AssetAlgorithm, "System.Security.Cryptography.SHA512", "C# SHA-512 hash"},
	{regexp.MustCompile(`\bTripleDES\.Create\b|\bTripleDESCryptoServiceProvider\b`), "sym/3des", "3DES", model.AssetAlgorithm, "System.Security.Cryptography.TripleDES", "C# 3DES cipher"},
	{regexp.MustCompile(`\bSslProtocols\.Tls\b`), "proto/tls-1.0", "TLS 1.0", model.AssetProtocol, "SslProtocols.Tls", "C# TLS 1.0"},
	{regexp.MustCompile(`\bSslProtocols\.Tls11\b`), "proto/tls-1.1", "TLS 1.1", model.AssetProtocol, "SslProtocols.Tls11", "C# TLS 1.1"},
	{regexp.MustCompile(`\bSslProtocols\.Tls12\b`), "proto/tls-1.2", "TLS 1.2", model.AssetProtocol, "SslProtocols.Tls12", "C# TLS 1.2"},
	{regexp.MustCompile(`\bSslProtocols\.Tls13\b`), "proto/tls-1.3", "TLS 1.3", model.AssetProtocol, "SslProtocols.Tls13", "C# TLS 1.3"},
}

func scanPatternFile(path, displayPath, lang string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()

	var rules []patternRule
	switch lang {
	case "python":
		rules = pythonRules
	case "js":
		rules = jsRules
	case "java":
		rules = javaRules
	case "csharp":
		rules = csharpRules
	default:
		return
	}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") {
			continue
		}

		for _, r := range rules {
			if loc := r.re.FindStringIndex(line); loc != nil {
				emitCodeAsset(r.algID, r.name, 0, r.assetType, model.EvidenceInferred, displayPath, lineNo, loc[0]+1, r.symbol, r.detail, cat, at, res)
			}
		}

		if lang == "python" {
			if m := pyRSABitsRe.FindStringSubmatchIndex(line); len(m) >= 4 {
				bits, _ := strconv.Atoi(line[m[2]:m[3]])
				algID, name := classifyRSABits(bits)
				emitCodeAsset(algID, name, bits, model.AssetAlgorithm, model.EvidenceInferred, displayPath, lineNo, m[0]+1, "python.rsa", "Python RSA key generation", cat, at, res)
			} else if loc := pyRSAGenericRe.FindStringIndex(line); loc != nil {
				emitCodeAsset("sig/rsa-2048", "RSA", 0, model.AssetAlgorithm, model.EvidenceInferred, displayPath, lineNo, loc[0]+1, "python.rsa", "Python RSA usage", cat, at, res)
			}
		}

		if lang == "js" {
			for _, m := range jsTLSFieldRe.FindAllStringSubmatch(line, -1) {
				if len(m) != 2 {
					continue
				}
				for _, tok := range strings.Split(m[1], ":") {
					tok = strings.TrimSpace(tok)
					if tok == "" {
						continue
					}
					if cl, err := cat.Lookup(tok, at); err == nil && cl.Found {
						atType := model.AssetAlgorithm
						if cl.Algorithm.Primitive == "protocol" {
							atType = model.AssetProtocol
						}
						emitCodeAsset(cl.Algorithm.ID, tok, 0, atType, model.EvidenceInferred, displayPath, lineNo, 1, "tls.options", "JS/TS TLS option", cat, at, res)
					}
				}
			}
		}
	}
}
