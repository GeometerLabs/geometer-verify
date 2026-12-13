// Package config scans server, proxy, OpenSSH, OpenSSL, Java security, and
// Kubernetes Ingress configuration files to inventory declared cryptographic
// protocols, key exchange groups, cipher suites, and signature algorithms.
package config

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/scan/catalogue"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/model"
)

const maxConfigFileBytes = 2 * 1024 * 1024

// Result holds assets and warnings produced by the configuration scanner.
type Result struct {
	Assets   []model.Asset
	Warnings []string
}

// ScanPath walks root (file or directory) and parses supported config files.
func ScanPath(root string, cat *catalogue.Catalogue, at time.Time) (Result, error) {
	var res Result
	info, err := os.Stat(root)
	if err != nil {
		return res, fmt.Errorf("config: stat %q: %w", root, err)
	}
	if !info.IsDir() {
		scanConfigFile(root, root, cat, at, &res)
		return res, nil
	}

	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("config: walk %s: %v", path, walkErr))
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", ".hg", ".svn":
				return filepath.SkipDir
			}
			return nil
		}
		if !isCandidateConfig(path, d.Name()) {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			rel = path
		}
		scanConfigFile(path, filepath.ToSlash(rel), cat, at, &res)
		return nil
	})
	return res, err
}

func isCandidateConfig(path, base string) bool {
	lower := strings.ToLower(base)
	ext := strings.ToLower(filepath.Ext(lower))
	switch lower {
	case "nginx.conf", "httpd.conf", "apache2.conf", "haproxy.cfg",
		"sshd_config", "ssh_config", "openssl.cnf", "java.security":
		return true
	}
	if strings.Contains(lower, "sshd_config") || strings.Contains(lower, "ssh_config") ||
		strings.Contains(lower, "nginx") || strings.Contains(lower, "haproxy") ||
		strings.Contains(lower, "envoy") || strings.Contains(lower, "openssl") ||
		strings.Contains(lower, "ingress") {
		return ext == ".conf" || ext == ".cfg" || ext == ".cnf" || ext == ".yaml" || ext == ".yml" || ext == ""
	}
	switch ext {
	case ".conf", ".cfg", ".cnf", ".yaml", ".yml", ".security":
		return true
	}
	_ = path
	return false
}

func scanConfigFile(path, displayPath string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	fi, err := os.Stat(path)
	if err != nil || fi.Size() == 0 || fi.Size() > maxConfigFileBytes {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("config: open %s: %v", displayPath, err))
		return
	}
	defer func() { _ = f.Close() }()

	base := strings.ToLower(filepath.Base(path))
	ext := strings.ToLower(filepath.Ext(base))

	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("config: read %s: %v", displayPath, err))
		return
	}

	content := strings.Join(lines, "\n")

	switch {
	case strings.Contains(base, "sshd_config") || strings.Contains(base, "ssh_config"):
		parseOpenSSH(lines, displayPath, cat, at, res)
	case (strings.Contains(base, "openssl") && ext == ".cnf") || (ext == ".cnf" && (strings.Contains(content, "[req]") || strings.Contains(content, "default_bits") || strings.Contains(content, "default_md"))):
		parseOpenSSL(lines, displayPath, cat, at, res)
	case base == "java.security" || ext == ".security":
		parseJavaSecurity(lines, displayPath, cat, at, res)
	case ext == ".yaml" || ext == ".yml":
		if strings.Contains(content, "ecdh_curves") || strings.Contains(content, "tls_minimum_protocol_version") || strings.Contains(content, "cipher_suites") {
			parseEnvoyYAML(lines, displayPath, cat, at, res)
		}
		if strings.Contains(content, "kind: Ingress") || strings.Contains(content, "ingress.kubernetes.io") {
			parseK8sIngressYAML(lines, displayPath, cat, at, res)
		}
	default:
		// Nginx, Apache, HAProxy, or generic .conf/.cfg files.
		if strings.Contains(content, "ssl_protocols") || strings.Contains(content, "ssl_ecdh_curve") || strings.Contains(content, "ssl_ciphers") {
			parseNginx(lines, displayPath, cat, at, res)
		}
		if strings.Contains(content, "SSLProtocol") || strings.Contains(content, "SSLCipherSuite") || strings.Contains(content, "SSLOpenSSLConfCmd") {
			parseApache(lines, displayPath, cat, at, res)
		}
		if strings.Contains(content, "ssl-default-bind-") || strings.Contains(base, "haproxy") {
			parseHAProxy(lines, displayPath, cat, at, res)
		}
		if strings.Contains(content, "KexAlgorithms") || strings.Contains(content, "HostKeyAlgorithms") {
			parseOpenSSH(lines, displayPath, cat, at, res)
		}
		if strings.Contains(content, "MinProtocol") || strings.Contains(content, "SignatureAlgorithms") || strings.Contains(content, "default_bits") || strings.Contains(content, "default_md") {
			parseOpenSSL(lines, displayPath, cat, at, res)
		}
	}
}

func emitToken(tok, symbol, detail, file string, line int, assetType model.AssetType, cat *catalogue.Catalogue, at time.Time, res *Result) {
	tok = strings.Trim(strings.TrimSpace(tok), `"' ;,`)
	if tok == "" || strings.HasPrefix(tok, "!") || strings.HasPrefix(tok, "-") {
		return
	}
	tok = strings.TrimPrefix(tok, "+")
	if cl, err := cat.Lookup(tok, at); err == nil && cl.Found {
		if assetType == "" {
			if cl.Algorithm.Primitive == "protocol" {
				assetType = model.AssetProtocol
			} else {
				assetType = model.AssetAlgorithm
			}
		}
		asset := model.AssetFromClassification(tok, assetType, cl, model.EvidenceDeclared, "config", model.Occurrence{
			File:   file,
			Line:   line,
			Symbol: symbol,
			Detail: detail,
		})
		res.Assets = append(res.Assets, asset)
		return
	}
	// Try extracting known primitives from compound cipher suite names (e.g. ECDHE-RSA-AES128-GCM-SHA256).
	for _, extracted := range extractAlgorithmsFromCipherString(tok) {
		cl, err := cat.Lookup(extracted, at)
		if err != nil || !cl.Found {
			continue
		}
		asset := model.AssetFromClassification(extracted, model.AssetAlgorithm, cl, model.EvidenceDeclared, "config", model.Occurrence{
			File:   file,
			Line:   line,
			Symbol: symbol,
			Detail: fmt.Sprintf("%s (from %s)", detail, tok),
		})
		res.Assets = append(res.Assets, asset)
	}
}

func parseNginx(lines []string, file string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	for i, raw := range lines {
		line := stripComment(raw, "#")
		if line == "" {
			continue
		}
		line = strings.TrimSuffix(line, ";")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		dir := fields[0]
		rest := strings.Join(fields[1:], " ")
		switch dir {
		case "ssl_protocols":
			for _, tok := range fields[1:] {
				emitToken(tok, "nginx.ssl_protocols", "nginx TLS protocol", file, i+1, model.AssetProtocol, cat, at, res)
			}
		case "ssl_ecdh_curve":
			for _, tok := range splitMulti(rest, ":", ",", " ") {
				emitToken(tok, "nginx.ssl_ecdh_curve", "nginx ECDH/KEM group", file, i+1, model.AssetAlgorithm, cat, at, res)
			}
		case "ssl_ciphers", "ssl_conf_command":
			for _, tok := range splitMulti(rest, ":", ",", " ") {
				emitToken(tok, "nginx."+dir, "nginx TLS setting", file, i+1, "", cat, at, res)
			}
		}
	}
}

func parseApache(lines []string, file string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	for i, raw := range lines {
		line := stripComment(raw, "#")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "SSLProtocol":
			for _, tok := range fields[1:] {
				if strings.HasPrefix(tok, "-") || strings.EqualFold(tok, "all") {
					continue
				}
				emitToken(tok, "apache.SSLProtocol", "Apache TLS protocol", file, i+1, model.AssetProtocol, cat, at, res)
			}
		case "SSLCipherSuite":
			for _, tok := range splitMulti(strings.Join(fields[1:], " "), ":", " ") {
				emitToken(tok, "apache.SSLCipherSuite", "Apache cipher suite", file, i+1, model.AssetAlgorithm, cat, at, res)
			}
		case "SSLOpenSSLConfCmd":
			if len(fields) >= 3 {
				for _, tok := range splitMulti(strings.Join(fields[2:], " "), ":", ",", " ") {
					emitToken(tok, "apache.SSLOpenSSLConfCmd."+fields[1], "Apache OpenSSL command", file, i+1, "", cat, at, res)
				}
			}
		}
	}
}

func parseHAProxy(lines []string, file string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	for i, raw := range lines {
		line := stripComment(raw, "#")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := fields[0]
		switch {
		case strings.HasPrefix(key, "ssl-default-bind-ciphers"), strings.HasPrefix(key, "ssl-default-server-ciphers"):
			for _, tok := range splitMulti(strings.Join(fields[1:], " "), ":", " ") {
				emitToken(tok, "haproxy."+key, "HAProxy TLS cipher", file, i+1, model.AssetAlgorithm, cat, at, res)
			}
		case key == "ssl-default-bind-options" || key == "bind":
			for j, f := range fields {
				if f == "curves" && j+1 < len(fields) {
					for _, c := range splitMulti(fields[j+1], ":", ",") {
						emitToken(c, "haproxy.curves", "HAProxy TLS curve/group", file, i+1, model.AssetAlgorithm, cat, at, res)
					}
				}
				if strings.HasPrefix(f, "ssl-min-ver") && j+1 < len(fields) {
					emitToken(fields[j+1], "haproxy.ssl-min-ver", "HAProxy min TLS version", file, i+1, model.AssetProtocol, cat, at, res)
				}
				if strings.HasPrefix(f, "force-tlsv") {
					ver := strings.Replace(f, "force-", "", 1)
					emitToken(ver, "haproxy."+f, "HAProxy forced TLS version", file, i+1, model.AssetProtocol, cat, at, res)
				}
			}
		}
	}
}

func parseEnvoyYAML(lines []string, file string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	inListKey := ""
	for i, raw := range lines {
		line := stripComment(raw, "#")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "tls_minimum_protocol_version:") || strings.HasPrefix(trimmed, "tls_maximum_protocol_version:") {
			inListKey = ""
			parts := strings.SplitN(trimmed, ":", 2)
			val := strings.TrimSpace(parts[1])
			emitToken(val, "envoy."+strings.TrimSpace(parts[0]), "Envoy TLS protocol", file, i+1, model.AssetProtocol, cat, at, res)
			continue
		}
		if strings.HasPrefix(trimmed, "ecdh_curves:") || strings.HasPrefix(trimmed, "cipher_suites:") {
			parts := strings.SplitN(trimmed, ":", 2)
			inListKey = strings.TrimSpace(parts[0])
			inline := strings.Trim(strings.TrimSpace(parts[1]), "[]")
			if inline != "" {
				for _, tok := range splitMulti(inline, ",", ":") {
					emitToken(tok, "envoy."+inListKey, "Envoy TLS "+inListKey, file, i+1, model.AssetAlgorithm, cat, at, res)
				}
				inListKey = ""
			}
			continue
		}
		if inListKey != "" && strings.HasPrefix(trimmed, "-") {
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			emitToken(val, "envoy."+inListKey, "Envoy TLS "+inListKey, file, i+1, model.AssetAlgorithm, cat, at, res)
			continue
		}
		if strings.Contains(trimmed, ":") {
			inListKey = ""
		}
	}
}

func parseOpenSSH(lines []string, file string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	for i, raw := range lines {
		line := stripComment(raw, "#")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := fields[0]
		switch strings.ToLower(key) {
		case "kexalgorithms", "hostkeyalgorithms", "ciphers", "macs", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes":
			val := strings.Join(fields[1:], ",")
			for _, tok := range strings.Split(val, ",") {
				tok = strings.TrimSpace(tok)
				if tok == "" || strings.HasPrefix(tok, "-") {
					continue
				}
				tok = strings.TrimPrefix(tok, "+")
				tok = strings.TrimPrefix(tok, "^")
				var cl catalogue.Classification
				var err error
				switch strings.ToLower(key) {
				case "kexalgorithms":
					cl, err = cat.LookupSSHKex(tok, at)
				case "hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes":
					cl, err = cat.LookupSSHHostKey(tok, at)
				}
				if err != nil || !cl.Found {
					cl, err = cat.Lookup(tok, at)
				}
				if err != nil {
					continue
				}
				asset := model.AssetFromClassification(tok, model.AssetAlgorithm, cl, model.EvidenceDeclared, "config", model.Occurrence{
					File:   file,
					Line:   i + 1,
					Symbol: "openssh." + key,
					Detail: "OpenSSH " + key,
				})
				res.Assets = append(res.Assets, asset)
			}
		}
	}
}

func parseOpenSSL(lines []string, file string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	for i, raw := range lines {
		line := stripComment(raw, "#")
		if !strings.Contains(line, "=") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		switch key {
		case "Groups", "Curves":
			for _, tok := range splitMulti(val, ":", ",") {
				emitToken(tok, "openssl."+key, "OpenSSL TLS group", file, i+1, model.AssetAlgorithm, cat, at, res)
			}
		case "SignatureAlgorithms":
			for _, tok := range splitMulti(val, ":", ",") {
				emitToken(tok, "openssl.SignatureAlgorithms", "OpenSSL signature algorithm", file, i+1, model.AssetAlgorithm, cat, at, res)
			}
		case "MinProtocol", "MaxProtocol":
			emitToken(val, "openssl."+key, "OpenSSL TLS protocol", file, i+1, model.AssetProtocol, cat, at, res)
		case "CipherString", "Ciphersuites":
			for _, tok := range splitMulti(val, ":", ",") {
				emitToken(tok, "openssl."+key, "OpenSSL cipher setting", file, i+1, model.AssetAlgorithm, cat, at, res)
			}
		case "default_bits":
			switch val {
			case "1024":
				emitToken("sig/rsa-1024", "openssl.default_bits", "OpenSSL default RSA key size (1024-bit)", file, i+1, model.AssetAlgorithm, cat, at, res)
			case "2048":
				emitToken("sig/rsa-2048", "openssl.default_bits", "OpenSSL default RSA key size (2048-bit)", file, i+1, model.AssetAlgorithm, cat, at, res)
			case "3072":
				emitToken("sig/rsa-3072", "openssl.default_bits", "OpenSSL default RSA key size (3072-bit)", file, i+1, model.AssetAlgorithm, cat, at, res)
			case "4096":
				emitToken("sig/rsa-4096", "openssl.default_bits", "OpenSSL default RSA key size (4096-bit)", file, i+1, model.AssetAlgorithm, cat, at, res)
			}
		case "default_md":
			emitToken(val, "openssl.default_md", "OpenSSL default certificate digest algorithm", file, i+1, model.AssetAlgorithm, cat, at, res)
		case "default_key_algorithm":
			emitToken(val, "openssl.default_key_algorithm", "OpenSSL default certificate key algorithm", file, i+1, model.AssetAlgorithm, cat, at, res)
		}
	}
}

func parseJavaSecurity(lines []string, file string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	// Join backslash-continued properties while preserving starting line numbers.
	for i := 0; i < len(lines); i++ {
		startLine := i + 1
		line := stripComment(lines[i], "#")
		if line == "" {
			continue
		}
		var sb strings.Builder
		for {
			trimmed := strings.TrimSpace(line)
			cont := strings.HasSuffix(trimmed, `\`)
			sb.WriteString(strings.TrimSuffix(trimmed, `\`))
			if !cont || i+1 >= len(lines) {
				break
			}
			i++
			line = stripComment(lines[i], "#")
		}
		full := sb.String()
		if !strings.Contains(full, "=") {
			continue
		}
		parts := strings.SplitN(full, "=", 2)
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		switch key {
		case "jdk.tls.namedGroups":
			for _, tok := range splitMulti(val, ",", " ") {
				emitToken(tok, "java."+key, "Java TLS named group", file, startLine, model.AssetAlgorithm, cat, at, res)
			}
		case "jdk.tls.disabledAlgorithms", "jdk.certpath.disabledAlgorithms":
			for _, tok := range splitMulti(val, ",") {
				tok = strings.TrimSpace(tok)
				if tok == "" || strings.Contains(tok, "keySize") || strings.Contains(tok, "usage") {
					continue
				}
				cl, err := cat.Lookup(tok, at)
				if err != nil || !cl.Found {
					continue
				}
				assetType := model.AssetAlgorithm
				if cl.Algorithm.Primitive == "protocol" {
					assetType = model.AssetProtocol
				}
				asset := model.AssetFromClassification(tok, assetType, cl, model.EvidenceDeclared, "config", model.Occurrence{
					File:   file,
					Line:   startLine,
					Symbol: "java." + key,
					Detail: "explicitly disabled in java.security",
				})
				asset.Metadata = map[string]string{"policy": "disabled"}
				res.Assets = append(res.Assets, asset)
			}
		}
	}
}

var k8sCipherRe = regexp.MustCompile(`(?i)(ssl-ciphers|ssl-protocols|ssl-ecdh-curve)\s*:\s*["']?([^"'\n]+)["']?`)

func parseK8sIngressYAML(lines []string, file string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	for i, raw := range lines {
		line := stripComment(raw, "#")
		if m := k8sCipherRe.FindStringSubmatch(line); len(m) == 3 {
			key := strings.ToLower(m[1])
			val := strings.TrimSpace(m[2])
			assetType := model.AssetAlgorithm
			if key == "ssl-protocols" {
				assetType = model.AssetProtocol
			}
			for _, tok := range splitMulti(val, ":", ",", " ") {
				emitToken(tok, "k8s.ingress."+key, "Kubernetes Ingress TLS annotation", file, i+1, assetType, cat, at, res)
			}
		}
	}
}

func stripComment(line, prefix string) string {
	if idx := strings.Index(line, prefix); idx >= 0 {
		line = line[:idx]
	}
	return strings.TrimSpace(line)
}

func splitMulti(s string, seps ...string) []string {
	f := []string{s}
	for _, sep := range seps {
		var next []string
		for _, item := range f {
			next = append(next, strings.Split(item, sep)...)
		}
		f = next
	}
	var out []string
	for _, item := range f {
		if t := strings.Trim(strings.TrimSpace(item), `"'`); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func extractAlgorithmsFromCipherString(cipher string) []string {
	u := strings.ToUpper(cipher)
	var out []string
	if strings.Contains(u, "3DES") || strings.Contains(u, "DES-CBC3") {
		out = append(out, "3DES")
	}
	if strings.Contains(u, "RC4") {
		out = append(out, "RC4")
	}
	if strings.Contains(u, "AES256-GCM") || strings.Contains(u, "AES_256_GCM") {
		out = append(out, "AES-256-GCM")
	} else if strings.Contains(u, "AES128-GCM") || strings.Contains(u, "AES_128_GCM") {
		out = append(out, "AES-128-GCM")
	} else if strings.Contains(u, "AES256") || strings.Contains(u, "AES_256") {
		out = append(out, "AES-256-CBC")
	} else if strings.Contains(u, "AES128") || strings.Contains(u, "AES_128") {
		out = append(out, "AES-128-CBC")
	}
	if strings.Contains(u, "CHACHA20") {
		out = append(out, "ChaCha20-Poly1305")
	}
	if strings.Contains(u, "MD5") {
		out = append(out, "MD5")
	} else if strings.HasSuffix(u, "-SHA") || strings.HasSuffix(u, "_SHA") || strings.Contains(u, "SHA1") {
		out = append(out, "SHA-1")
	}
	return out
}
