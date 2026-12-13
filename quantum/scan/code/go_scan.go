// Package code inspects Go source files using the Go standard library's
// go/parser, go/ast, and go/token packages to identify cryptographic imports,
// algorithm calls, key sizes, and explicit crypto/tls configuration structs.
package code

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/scan/catalogue"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/model"
)

func scanGoFile(path, displayPath string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("code: parse Go file %s: %v", displayPath, err))
		return
	}

	// Map local package alias -> full import path.
	aliases := make(map[string]string, len(file.Imports))
	for _, imp := range file.Imports {
		impPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		var alias string
		if imp.Name != nil && imp.Name.Name != "_" && imp.Name.Name != "." {
			alias = imp.Name.Name
		} else {
			parts := strings.Split(impPath, "/")
			alias = parts[len(parts)-1]
		}
		aliases[alias] = impPath

		pos := fset.Position(imp.Pos())
		emitGoImport(impPath, displayPath, pos.Line, pos.Column, cat, at, res)
	}

	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			inspectGoCall(node, aliases, fset, displayPath, cat, at, res)
		case *ast.CompositeLit:
			inspectGoCompositeLit(node, aliases, fset, displayPath, cat, at, res)
		}
		return true
	})
}

func emitGoImport(impPath, file string, line, col int, cat *catalogue.Catalogue, at time.Time, res *Result) {
	var algID, name string
	switch impPath {
	case "crypto/md5":
		algID, name = "hash/md5", "MD5"
	case "crypto/sha1":
		algID, name = "hash/sha1", "SHA-1"
	case "crypto/des":
		algID, name = "sym/3des", "3DES"
	case "crypto/rc4":
		algID, name = "sym/rc4", "RC4"
	case "crypto/dsa":
		algID, name = "sig/dsa", "DSA"
	case "crypto/ed25519":
		algID, name = "sig/ed25519", "Ed25519"
	case "crypto/mlkem":
		algID, name = "kem/ml-kem-768", "ML-KEM-768"
	case "crypto/mldsa":
		algID, name = "sig/ml-dsa-65", "ML-DSA-65"
	default:
		return
	}
	emitCodeAsset(algID, name, 0, model.AssetAlgorithm, model.EvidenceInferred, file, line, col, "import "+impPath, "Go standard library crypto import", cat, at, res)
}

func inspectGoCall(call *ast.CallExpr, aliases map[string]string, fset *token.FileSet, file string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return
	}
	ident, ok := sel.X.(*ast.Ident)
	if !ok {
		return
	}
	impPath, ok := aliases[ident.Name]
	if !ok {
		return
	}
	pos := fset.Position(call.Pos())
	fn := sel.Sel.Name
	sym := ident.Name + "." + fn

	switch impPath {
	case "crypto/rsa":
		if fn == "GenerateKey" && len(call.Args) >= 2 {
			bits := evalIntLiteral(call.Args[1])
			algID, name := classifyRSABits(bits)
			emitCodeAsset(algID, name, bits, model.AssetAlgorithm, model.EvidenceInferred, file, pos.Line, pos.Column, sym, fmt.Sprintf("RSA key generation (%d bits)", bits), cat, at, res)
		} else if strings.HasPrefix(fn, "Sign") || strings.HasPrefix(fn, "Verify") {
			emitCodeAsset("sig/rsa-2048", "RSA", 0, model.AssetAlgorithm, model.EvidenceInferred, file, pos.Line, pos.Column, sym, "RSA signature operation", cat, at, res)
		} else if strings.HasPrefix(fn, "Encrypt") || strings.HasPrefix(fn, "Decrypt") {
			emitCodeAsset("kex/rsa-key-transport", "RSA-KEX", 0, model.AssetAlgorithm, model.EvidenceInferred, file, pos.Line, pos.Column, sym, "RSA encryption/key transport", cat, at, res)
		}

	case "crypto/ecdsa":
		if fn == "GenerateKey" && len(call.Args) >= 1 {
			algID, name, bits := inferCurveFromExpr(call.Args[0], "sig")
			emitCodeAsset(algID, name, bits, model.AssetAlgorithm, model.EvidenceInferred, file, pos.Line, pos.Column, sym, "ECDSA key generation", cat, at, res)
		} else if strings.HasPrefix(fn, "Sign") || strings.HasPrefix(fn, "Verify") {
			emitCodeAsset("sig/ecdsa-p256", "ECDSA", 0, model.AssetAlgorithm, model.EvidenceInferred, file, pos.Line, pos.Column, sym, "ECDSA signature operation", cat, at, res)
		}

	case "crypto/ecdh":
		switch fn {
		case "P256":
			emitCodeAsset("kex/ecdh-p256", "ECDH-P256", 256, model.AssetAlgorithm, model.EvidenceInferred, file, pos.Line, pos.Column, sym, "ECDH P-256", cat, at, res)
		case "P384":
			emitCodeAsset("kex/ecdh-p384", "ECDH-P384", 384, model.AssetAlgorithm, model.EvidenceInferred, file, pos.Line, pos.Column, sym, "ECDH P-384", cat, at, res)
		case "P521":
			emitCodeAsset("kex/ecdh-p521", "ECDH-P521", 521, model.AssetAlgorithm, model.EvidenceInferred, file, pos.Line, pos.Column, sym, "ECDH P-521", cat, at, res)
		case "X25519":
			emitCodeAsset("kex/x25519", "X25519", 256, model.AssetAlgorithm, model.EvidenceInferred, file, pos.Line, pos.Column, sym, "X25519 key exchange", cat, at, res)
		}

	case "crypto/elliptic":
		switch fn {
		case "P256":
			emitCodeAsset("kex/ecdh-p256", "P-256", 256, model.AssetAlgorithm, model.EvidenceInferred, file, pos.Line, pos.Column, sym, "NIST P-256 curve", cat, at, res)
		case "P384":
			emitCodeAsset("kex/ecdh-p384", "P-384", 384, model.AssetAlgorithm, model.EvidenceInferred, file, pos.Line, pos.Column, sym, "NIST P-384 curve", cat, at, res)
		case "P521":
			emitCodeAsset("kex/ecdh-p521", "P-521", 521, model.AssetAlgorithm, model.EvidenceInferred, file, pos.Line, pos.Column, sym, "NIST P-521 curve", cat, at, res)
		}

	case "crypto/mlkem":
		switch {
		case strings.Contains(fn, "768"):
			emitCodeAsset("kem/ml-kem-768", "ML-KEM-768", 0, model.AssetAlgorithm, model.EvidenceInferred, file, pos.Line, pos.Column, sym, "ML-KEM-768 encapsulation", cat, at, res)
		case strings.Contains(fn, "1024"):
			emitCodeAsset("kem/ml-kem-1024", "ML-KEM-1024", 0, model.AssetAlgorithm, model.EvidenceInferred, file, pos.Line, pos.Column, sym, "ML-KEM-1024 encapsulation", cat, at, res)
		}

	case "crypto/mldsa":
		switch {
		case strings.Contains(fn, "44"):
			emitCodeAsset("sig/ml-dsa-44", "ML-DSA-44", 0, model.AssetAlgorithm, model.EvidenceInferred, file, pos.Line, pos.Column, sym, "ML-DSA-44 signature", cat, at, res)
		case strings.Contains(fn, "65"):
			emitCodeAsset("sig/ml-dsa-65", "ML-DSA-65", 0, model.AssetAlgorithm, model.EvidenceInferred, file, pos.Line, pos.Column, sym, "ML-DSA-65 signature", cat, at, res)
		case strings.Contains(fn, "87"):
			emitCodeAsset("sig/ml-dsa-87", "ML-DSA-87", 0, model.AssetAlgorithm, model.EvidenceInferred, file, pos.Line, pos.Column, sym, "ML-DSA-87 signature", cat, at, res)
		}

	case "crypto/md5":
		emitCodeAsset("hash/md5", "MD5", 0, model.AssetAlgorithm, model.EvidenceInferred, file, pos.Line, pos.Column, sym, "MD5 hash usage", cat, at, res)
	case "crypto/sha1":
		emitCodeAsset("hash/sha1", "SHA-1", 0, model.AssetAlgorithm, model.EvidenceInferred, file, pos.Line, pos.Column, sym, "SHA-1 hash usage", cat, at, res)
	case "crypto/des":
		emitCodeAsset("sym/3des", "3DES", 0, model.AssetAlgorithm, model.EvidenceInferred, file, pos.Line, pos.Column, sym, "DES/3DES cipher usage", cat, at, res)
	case "crypto/rc4":
		emitCodeAsset("sym/rc4", "RC4", 0, model.AssetAlgorithm, model.EvidenceInferred, file, pos.Line, pos.Column, sym, "RC4 stream cipher usage", cat, at, res)
	}
}

func inspectGoCompositeLit(lit *ast.CompositeLit, aliases map[string]string, fset *token.FileSet, file string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	sel, ok := lit.Type.(*ast.SelectorExpr)
	if !ok {
		return
	}
	ident, ok := sel.X.(*ast.Ident)
	if !ok || aliases[ident.Name] != "crypto/tls" || sel.Sel.Name != "Config" {
		return
	}
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		keyIdent, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		field := keyIdent.Name
		switch field {
		case "MinVersion", "MaxVersion":
			if name := extractSelectorName(kv.Value); name != "" {
				pos := fset.Position(kv.Pos())
				emitCodeAsset(name, name, 0, model.AssetProtocol, model.EvidenceDeclared, file, pos.Line, pos.Column, "tls.Config."+field, "explicit Go crypto/tls version setting", cat, at, res)
			}
		case "CurvePreferences":
			if sliceLit, ok := kv.Value.(*ast.CompositeLit); ok {
				for _, item := range sliceLit.Elts {
					if name := extractSelectorName(item); name != "" {
						pos := fset.Position(item.Pos())
						emitCodeAsset(name, name, 0, model.AssetAlgorithm, model.EvidenceDeclared, file, pos.Line, pos.Column, "tls.Config.CurvePreferences", "explicit Go crypto/tls CurvePreferences", cat, at, res)
					}
				}
			}
		case "CipherSuites":
			if sliceLit, ok := kv.Value.(*ast.CompositeLit); ok {
				for _, item := range sliceLit.Elts {
					if name := extractSelectorName(item); name != "" {
						pos := fset.Position(item.Pos())
						for _, alg := range mapGoTLSCipherSuite(name) {
							emitCodeAsset(alg, alg, 0, model.AssetAlgorithm, model.EvidenceDeclared, file, pos.Line, pos.Column, "tls.Config.CipherSuites", "from "+name, cat, at, res)
						}
					}
				}
			}
		}
	}
}

func extractSelectorName(expr ast.Expr) string {
	if sel, ok := expr.(*ast.SelectorExpr); ok {
		return sel.Sel.Name
	}
	return ""
}

func evalIntLiteral(expr ast.Expr) int {
	if bl, ok := expr.(*ast.BasicLit); ok && bl.Kind == token.INT {
		n, err := strconv.Atoi(bl.Value)
		if err == nil {
			return n
		}
	}
	return 0
}

func classifyRSABits(bits int) (string, string) {
	switch {
	case bits > 0 && bits < 2048:
		return "sig/rsa-1024", fmt.Sprintf("RSA-%d", bits)
	case bits >= 4096:
		return "sig/rsa-4096", fmt.Sprintf("RSA-%d", bits)
	case bits >= 3072:
		return "sig/rsa-3072", fmt.Sprintf("RSA-%d", bits)
	default:
		return "sig/rsa-2048", "RSA-2048"
	}
}

func inferCurveFromExpr(expr ast.Expr, prefix string) (string, string, int) {
	if call, ok := expr.(*ast.CallExpr); ok {
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			switch sel.Sel.Name {
			case "P256":
				return prefix + "/ecdsa-p256", "ECDSA-P256", 256
			case "P384":
				return prefix + "/ecdsa-p384", "ECDSA-P384", 384
			case "P521":
				return prefix + "/ecdsa-p521", "ECDSA-P521", 521
			}
		}
	}
	return prefix + "/ecdsa-p256", "ECDSA-P256", 256
}

func mapGoTLSCipherSuite(name string) []string {
	u := strings.ToUpper(name)
	var out []string
	if strings.Contains(u, "TLS_RSA_") {
		out = append(out, "kex/rsa-key-transport")
	}
	if strings.Contains(u, "RC4") {
		out = append(out, "sym/rc4")
	}
	if strings.Contains(u, "3DES") {
		out = append(out, "sym/3des")
	}
	if strings.Contains(u, "AES_256_GCM") {
		out = append(out, "sym/aes-256-gcm")
	} else if strings.Contains(u, "AES_128_GCM") {
		out = append(out, "sym/aes-128-gcm")
	} else if strings.Contains(u, "AES_256_CBC") {
		out = append(out, "sym/aes-256-cbc")
	} else if strings.Contains(u, "AES_128_CBC") {
		out = append(out, "sym/aes-128-cbc")
	}
	if strings.Contains(u, "CHACHA20_POLY1305") {
		out = append(out, "sym/chacha20-poly1305")
	}
	if strings.HasSuffix(u, "_SHA") {
		out = append(out, "hash/sha1")
	}
	return out
}
