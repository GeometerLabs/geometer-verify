// Package deps parses language dependency manifests and lockfiles (go.mod,
// pom.xml, build.gradle, package.json, package-lock.json, requirements.txt,
// pyproject.toml, poetry.lock, *.csproj, Cargo.toml, Cargo.lock) and evaluates
// discovered cryptographic libraries and runtimes against the dated catalogue.
package deps

import (
	"bufio"
	"encoding/json"
	"encoding/xml"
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

const maxDepFileBytes = 8 * 1024 * 1024

// Result holds library assets and warnings discovered by the dependency scanner.
type Result struct {
	Assets   []model.Asset
	Warnings []string
}

// ScanPath walks root (file or directory) and inspects supported dependency files.
func ScanPath(root string, cat *catalogue.Catalogue, at time.Time) (Result, error) {
	var res Result
	info, err := os.Stat(root)
	if err != nil {
		return res, fmt.Errorf("deps: stat %q: %w", root, err)
	}
	if !info.IsDir() {
		scanDepFile(root, root, cat, at, &res)
		return res, nil
	}

	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("deps: walk %s: %v", path, walkErr))
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", ".hg", ".svn", "target", "dist", "build":
				return filepath.SkipDir
			}
			return nil
		}
		if !isDepFile(d.Name()) {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			rel = path
		}
		scanDepFile(path, filepath.ToSlash(rel), cat, at, &res)
		return nil
	})
	return res, err
}

func isDepFile(base string) bool {
	lower := strings.ToLower(base)
	switch lower {
	case "go.mod", "pom.xml", "build.gradle", "build.gradle.kts",
		"package.json", "package-lock.json",
		"requirements.txt", "pyproject.toml", "poetry.lock",
		"cargo.toml", "cargo.lock":
		return true
	}
	return strings.HasSuffix(lower, ".csproj")
}

func scanDepFile(path, displayPath string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	fi, err := os.Stat(path)
	if err != nil || fi.Size() == 0 || fi.Size() > maxDepFileBytes {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("deps: read %s: %v", displayPath, err))
		return
	}

	base := strings.ToLower(filepath.Base(path))
	switch {
	case base == "go.mod":
		parseGoMod(data, displayPath, cat, at, res)
	case base == "pom.xml":
		parsePomXML(data, displayPath, cat, at, res)
	case base == "build.gradle" || base == "build.gradle.kts":
		parseGradle(data, displayPath, cat, at, res)
	case base == "package.json":
		parsePackageJSON(data, displayPath, cat, at, res)
	case base == "package-lock.json":
		parsePackageLockJSON(data, displayPath, cat, at, res)
	case base == "requirements.txt":
		parseRequirementsTxt(data, displayPath, cat, at, res)
	case base == "pyproject.toml":
		parsePyprojectToml(data, displayPath, cat, at, res)
	case base == "poetry.lock":
		parseTomlLockPackages(data, displayPath, "poetry.lock", cat, at, res)
	case strings.HasSuffix(base, ".csproj"):
		parseCsproj(data, displayPath, cat, at, res)
	case base == "cargo.toml":
		parseCargoToml(data, displayPath, cat, at, res)
	case base == "cargo.lock":
		parseTomlLockPackages(data, displayPath, "Cargo.lock", cat, at, res)
	}
}

func recordLibrary(libName, version, catalogueQuery, displayPath string, line int, symbol string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	query := catalogueQuery
	if query == "" {
		query = libName
	}
	la, err := cat.LookupLibrary(query, version, at)
	if err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("deps: %s:%d: %v", displayPath, line, err))
		return
	}
	asset := model.Asset{
		Name:               libName,
		AssetType:          model.AssetLibrary,
		QuantumStatus:      catalogue.StatusUnknown,
		EvidenceLevel:      model.EvidenceInferred,
		Scanner:            "deps",
		LibraryName:        libName,
		LibraryVersion:     version,
		LibrarySupportsPQC: la.SupportsPQC,
		Occurrences: []model.Occurrence{
			{
				File:   displayPath,
				Line:   line,
				Symbol: symbol,
				Detail: fmt.Sprintf("%s %s", libName, version),
			},
		},
	}
	if la.Found {
		asset.CatalogueID = "lib/" + la.Library.ID
		asset.QuantumStatus = la.Status
		asset.Basis = la.Basis
		asset.SourceID = la.SourceID
		asset.Metadata = map[string]string{
			"notes":               la.Notes,
			"min_pqc_version":     la.MissingMinVersion,
			"supports_hybrid_kex": fmt.Sprintf("%t", la.SupportsHybrid),
		}
		if len(la.SupportedAlgorithms) > 0 {
			asset.Metadata["supported_algorithms"] = strings.Join(la.SupportedAlgorithms, ",")
		}
		asset.Occurrences[0].Detail = la.Notes
	} else {
		// Known third-party crypto dependency tracked even if not yet in libraries.json.
		asset.Metadata = map[string]string{
			"notes": "Cryptographic dependency detected; verify PQC support in release notes.",
		}
	}
	asset.ID = asset.Fingerprint()
	res.Assets = append(res.Assets, asset)
}

func parseGoMod(data []byte, file string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "go":
			recordLibrary("go", fields[1], "go", file, lineNo, "go.mod:go", cat, at, res)
		case "toolchain":
			ver := strings.TrimPrefix(fields[1], "go")
			recordLibrary("go", ver, "go", file, lineNo, "go.mod:toolchain", cat, at, res)
		default:
			modPath := fields[0]
			ver := fields[1]
			if modPath == "require" && len(fields) >= 3 {
				modPath = fields[1]
				ver = fields[2]
			}
			if isInterestingGoModule(modPath) {
				recordLibrary(modPath, ver, "", file, lineNo, "go.mod:require", cat, at, res)
			}
		}
	}
}

func isInterestingGoModule(modPath string) bool {
	l := strings.ToLower(modPath)
	return strings.Contains(l, "golang.org/x/crypto") ||
		strings.Contains(l, "cloudflare/circl") ||
		strings.Contains(l, "golang-jwt") ||
		strings.Contains(l, "go-jose") ||
		strings.Contains(l, "openssl")
}

type pomProject struct {
	Properties struct {
		Entries []struct {
			XMLName xml.Name
			Value   string `xml:",chardata"`
		} `xml:",any"`
	} `xml:"properties"`
	Dependencies struct {
		Dependency []struct {
			GroupID    string `xml:"groupId"`
			ArtifactID string `xml:"artifactId"`
			Version    string `xml:"version"`
		} `xml:"dependency"`
	} `xml:"dependencies"`
}

func parsePomXML(data []byte, file string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	var p pomProject
	if err := xml.Unmarshal(data, &p); err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("deps: parse %s: %v", file, err))
		return
	}
	for _, prop := range p.Properties.Entries {
		name := prop.XMLName.Local
		val := strings.TrimSpace(prop.Value)
		if val == "" {
			continue
		}
		if name == "java.version" || name == "maven.compiler.release" || name == "maven.compiler.target" {
			recordLibrary("java", val, "java", file, 1, "pom.xml:"+name, cat, at, res)
		}
	}
	for _, d := range p.Dependencies.Dependency {
		l := strings.ToLower(d.GroupID + ":" + d.ArtifactID)
		if strings.Contains(l, "bouncycastle") || strings.Contains(l, "conscrypt") || strings.Contains(l, "tink") || strings.Contains(l, "jjwt") || strings.Contains(l, "nimbus-jose") {
			recordLibrary(d.GroupID+":"+d.ArtifactID, d.Version, "", file, 1, "pom.xml:dependency", cat, at, res)
		}
	}
}

var (
	gradleJavaRe = regexp.MustCompile(`(?i)(?:JavaLanguageVersion\.of|sourceCompatibility\s*=\s*|targetCompatibility\s*=\s*)\(?['"]?(?:1\.)?(\d+)['"]?\)?`)
	gradleDepRe  = regexp.MustCompile(`['"]([a-zA-Z0-9_.-]+:[a-zA-Z0-9_.-]+):([0-9][a-zA-Z0-9_.-]*)['"]`)
)

func parseGradle(data []byte, file string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		if m := gradleJavaRe.FindStringSubmatch(line); len(m) == 2 {
			recordLibrary("java", m[1], "java", file, i+1, "gradle:java", cat, at, res)
		}
		if m := gradleDepRe.FindStringSubmatch(line); len(m) == 3 {
			l := strings.ToLower(m[1])
			if strings.Contains(l, "bouncycastle") || strings.Contains(l, "conscrypt") || strings.Contains(l, "tink") || strings.Contains(l, "jose") {
				recordLibrary(m[1], m[2], "", file, i+1, "gradle:dependency", cat, at, res)
			}
		}
	}
}

type packageJSON struct {
	Engines         map[string]string `json:"engines"`
	Dependencies    map[string]string `json:"dependencies"`
	DevDependencies map[string]string `json:"devDependencies"`
}

func parsePackageJSON(data []byte, file string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	var pkg packageJSON
	if err := json.Unmarshal(data, &pkg); err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("deps: parse %s: %v", file, err))
		return
	}
	if nodeVer, ok := pkg.Engines["node"]; ok && nodeVer != "" {
		recordLibrary("nodejs", cleanVersionConstraint(nodeVer), "nodejs", file, 1, "package.json:engines.node", cat, at, res)
	}
	for _, depMap := range []map[string]string{pkg.Dependencies, pkg.DevDependencies} {
		for name, ver := range depMap {
			if isInterestingNodePkg(name) {
				recordLibrary(name, cleanVersionConstraint(ver), "", file, 1, "package.json:dependencies", cat, at, res)
			}
		}
	}
}

type packageLockJSON struct {
	Packages map[string]struct {
		Version string `json:"version"`
	} `json:"packages"`
	Dependencies map[string]struct {
		Version string `json:"version"`
	} `json:"dependencies"`
}

func parsePackageLockJSON(data []byte, file string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	var lock packageLockJSON
	if err := json.Unmarshal(data, &lock); err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("deps: parse %s: %v", file, err))
		return
	}
	for pathKey, entry := range lock.Packages {
		if pathKey == "" {
			continue
		}
		name := pathKey
		if idx := strings.LastIndex(pathKey, "node_modules/"); idx >= 0 {
			name = pathKey[idx+len("node_modules/"):]
		}
		if isInterestingNodePkg(name) {
			recordLibrary(name, entry.Version, "", file, 1, "package-lock.json", cat, at, res)
		}
	}
	for name, entry := range lock.Dependencies {
		if isInterestingNodePkg(name) {
			recordLibrary(name, entry.Version, "", file, 1, "package-lock.json", cat, at, res)
		}
	}
}

func isInterestingNodePkg(name string) bool {
	switch strings.ToLower(name) {
	case "jsonwebtoken", "jose", "node-forge", "crypto-js", "tweetnacl", "noble-curves", "@noble/curves", "@noble/post-quantum", "elliptic", "ssh2":
		return true
	default:
		return false
	}
}

var reqLineRe = regexp.MustCompile(`^([A-Za-z0-9_.-]+)\s*(?:==|>=|<=|~=|!=|>|<)?\s*([0-9][A-Za-z0-9_.*+-]*)?`)

func parseRequirementsTxt(data []byte, file string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	lines := strings.Split(string(data), "\n")
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" || strings.HasPrefix(line, "-") {
			continue
		}
		m := reqLineRe.FindStringSubmatch(line)
		if len(m) < 2 {
			continue
		}
		name := strings.ToLower(m[1])
		ver := ""
		if len(m) >= 3 {
			ver = m[2]
		}
		if catQuery, ok := mapPythonCryptoPkg(name); ok {
			recordLibrary(name, ver, catQuery, file, i+1, "requirements.txt", cat, at, res)
		}
	}
}

var pyDepRe = regexp.MustCompile(`["']([A-Za-z0-9_.-]+)\s*(?:==|>=|<=|~=|!=|>|<)?\s*([0-9][A-Za-z0-9_.*+-]*)?`)

func parsePyprojectToml(data []byte, file string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		if m := pyDepRe.FindStringSubmatch(line); len(m) >= 2 {
			name := strings.ToLower(m[1])
			ver := ""
			if len(m) >= 3 {
				ver = m[2]
			}
			if catQuery, ok := mapPythonCryptoPkg(name); ok {
				recordLibrary(name, ver, catQuery, file, i+1, "pyproject.toml", cat, at, res)
			}
		}
		// Poetry style: cryptography = "^44.0.0"
		if strings.Contains(line, "=") {
			parts := strings.SplitN(line, "=", 2)
			name := strings.ToLower(strings.TrimSpace(parts[0]))
			if catQuery, ok := mapPythonCryptoPkg(name); ok {
				ver := cleanVersionConstraint(strings.Trim(strings.TrimSpace(parts[1]), `"'`))
				recordLibrary(name, ver, catQuery, file, i+1, "pyproject.toml", cat, at, res)
			}
		}
	}
}

func mapPythonCryptoPkg(name string) (string, bool) {
	switch strings.ToLower(name) {
	case "cryptography":
		return "python-cryptography", true
	case "pyopenssl", "pycryptodome", "pycryptodomex", "paramiko", "pyjwt", "jwcrypto", "ecdsa", "rsa", "liboqs-python":
		return "", true
	default:
		return "", false
	}
}

type csprojProject struct {
	PropertyGroups []struct {
		TargetFramework  string `xml:"TargetFramework"`
		TargetFrameworks string `xml:"TargetFrameworks"`
	} `xml:"PropertyGroup"`
	ItemGroups []struct {
		PackageReferences []struct {
			Include string `xml:"Include,attr"`
			Version string `xml:"Version,attr"`
		} `xml:"PackageReference"`
	} `xml:"ItemGroup"`
}

func parseCsproj(data []byte, file string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	var proj csprojProject
	if err := xml.Unmarshal(data, &proj); err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("deps: parse %s: %v", file, err))
		return
	}
	for _, pg := range proj.PropertyGroups {
		tfms := pg.TargetFramework
		if tfms == "" {
			tfms = pg.TargetFrameworks
		}
		for _, tfm := range strings.Split(tfms, ";") {
			tfm = strings.ToLower(strings.TrimSpace(tfm))
			if strings.HasPrefix(tfm, "net") {
				ver := strings.TrimPrefix(tfm, "net")
				if ver != "" && ver[0] >= '0' && ver[0] <= '9' {
					recordLibrary("dotnet", ver, "dotnet", file, 1, "csproj:TargetFramework", cat, at, res)
				}
			}
		}
	}
	for _, ig := range proj.ItemGroups {
		for _, pr := range ig.PackageReferences {
			l := strings.ToLower(pr.Include)
			if strings.Contains(l, "bouncycastle") || strings.Contains(l, "cryptography") || strings.Contains(l, "jwt") || strings.Contains(l, "ssh") {
				recordLibrary(pr.Include, pr.Version, "", file, 1, "csproj:PackageReference", cat, at, res)
			}
		}
	}
}

func parseCargoToml(data []byte, file string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	lines := strings.Split(string(data), "\n")
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if !strings.Contains(line, "=") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		name := strings.ToLower(strings.TrimSpace(parts[0]))
		if catQuery, ok := mapRustCryptoCrate(name); ok {
			val := strings.TrimSpace(parts[1])
			ver := extractCargoVersion(val)
			recordLibrary(name, ver, catQuery, file, i+1, "Cargo.toml", cat, at, res)
		}
	}
}

func parseTomlLockPackages(data []byte, file, symbol string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	lines := strings.Split(string(data), "\n")
	var curName, curVer string
	var startLine int
	flush := func() {
		if curName == "" {
			return
		}
		if symbol == "poetry.lock" {
			if catQuery, ok := mapPythonCryptoPkg(curName); ok {
				recordLibrary(curName, curVer, catQuery, file, startLine, symbol, cat, at, res)
			}
		} else {
			if catQuery, ok := mapRustCryptoCrate(curName); ok {
				recordLibrary(curName, curVer, catQuery, file, startLine, symbol, cat, at, res)
			}
		}
		curName, curVer = "", ""
	}
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "[[package]]" {
			flush()
			startLine = i + 1
			continue
		}
		if strings.HasPrefix(line, "name") && strings.Contains(line, "=") {
			parts := strings.SplitN(line, "=", 2)
			curName = strings.Trim(strings.TrimSpace(parts[1]), `"'`)
		} else if strings.HasPrefix(line, "version") && strings.Contains(line, "=") {
			parts := strings.SplitN(line, "=", 2)
			curVer = strings.Trim(strings.TrimSpace(parts[1]), `"'`)
		}
	}
	flush()
}

func mapRustCryptoCrate(name string) (string, bool) {
	switch strings.ToLower(name) {
	case "openssl", "openssl-sys":
		return "openssl", true
	case "aws-lc-rs", "aws-lc-sys":
		return "aws-lc", true
	case "rustls", "ring", "rsa", "p256", "p384", "ed25519-dalek", "x25519-dalek", "ml-kem", "ml-dsa", "pqcrypto-kyber", "pqcrypto-dilithium":
		return "", true
	default:
		return "", false
	}
}

var cargoVerRe = regexp.MustCompile(`version\s*=\s*"([^"]+)"`)

func extractCargoVersion(val string) string {
	if m := cargoVerRe.FindStringSubmatch(val); len(m) == 2 {
		return cleanVersionConstraint(m[1])
	}
	return cleanVersionConstraint(strings.Trim(val, `"'`))
}

func cleanVersionConstraint(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimLeft(s, "^~>=<!vV ")
	if idx := strings.IndexAny(s, " ,|"); idx >= 0 {
		s = s[:idx]
	}
	return s
}
