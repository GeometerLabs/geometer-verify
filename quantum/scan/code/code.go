// Package code coordinates source-code scanning across Go (AST-parsed via stdlib)
// and Python, JavaScript/TypeScript, Java, and C# (pattern-scanned).
package code

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/GeometerLabs/geometer-verify/quantum/scan/catalogue"
	"github.com/GeometerLabs/geometer-verify/quantum/scan/model"
)

const maxCodeFileBytes = 2 * 1024 * 1024

// Result holds assets and warnings collected by the source-code scanner.
type Result struct {
	Assets   []model.Asset
	Warnings []string
}

// ScanPath walks root (file or directory) and scans supported source files.
func ScanPath(root string, cat *catalogue.Catalogue, at time.Time) (Result, error) {
	var res Result
	info, err := os.Stat(root)
	if err != nil {
		return res, fmt.Errorf("code: stat %q: %w", root, err)
	}
	if !info.IsDir() {
		scanOneFile(root, root, cat, at, &res)
		return res, nil
	}

	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("code: walk %s: %v", path, walkErr))
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", ".hg", ".svn", "dist", "build", "target":
				return filepath.SkipDir
			}
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			rel = path
		}
		scanOneFile(path, filepath.ToSlash(rel), cat, at, &res)
		return nil
	})
	return res, err
}

func scanOneFile(path, displayPath string, cat *catalogue.Catalogue, at time.Time, res *Result) {
	fi, err := os.Stat(path)
	if err != nil || fi.Size() == 0 || fi.Size() > maxCodeFileBytes {
		return
	}
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".go":
		scanGoFile(path, displayPath, cat, at, res)
	case ".py":
		scanPatternFile(path, displayPath, "python", cat, at, res)
	case ".js", ".ts", ".mjs", ".cjs", ".tsx":
		scanPatternFile(path, displayPath, "js", cat, at, res)
	case ".java":
		scanPatternFile(path, displayPath, "java", cat, at, res)
	case ".cs":
		scanPatternFile(path, displayPath, "csharp", cat, at, res)
	}
}

func emitCodeAsset(
	query, name string,
	keySize int,
	assetType model.AssetType,
	evidence model.EvidenceLevel,
	file string,
	line, col int,
	symbol, detail string,
	cat *catalogue.Catalogue,
	at time.Time,
	res *Result,
) {
	cl, err := cat.Lookup(query, at)
	if err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("code: %s:%d: %v", file, line, err))
		return
	}
	asset := model.AssetFromClassification(name, assetType, cl, evidence, "code", model.Occurrence{
		File:   file,
		Line:   line,
		Column: col,
		Symbol: symbol,
		Detail: detail,
	})
	if keySize > 0 {
		asset.KeySize = keySize
		asset.ID = asset.Fingerprint()
	}
	res.Assets = append(res.Assets, asset)
}
