package lint

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

func TestLintACPJSONL(t *testing.T) {
	valid := `{"id":"SKU-1","title":"Cotton Tee","description":"100% cotton","price":"999.00 INR","availability":"in_stock","link":"https://store.example/p/sku-1","enable_search":true,"enable_checkout":true,"seller_tos":"https://store.example/tos","seller_privacy_policy":"https://store.example/privacy","return_policy":"7-day return"}` + "\n"
	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	_, _ = zw.Write([]byte(valid))
	_ = zw.Close()

	rep, err := LintACPJSONL(&gzBuf, true)
	if err != nil {
		t.Fatalf("LintACPJSONL: %v", err)
	}
	if !rep.OK() || rep.ItemsChecked != 1 {
		t.Fatalf("expected OK with 1 item, got %+v", rep)
	}

	bad := `{"id":"SKU-1","title":"Cotton Tee","description":"desc","price":"INR 999","availability":"unknown","link":"https://store.example/p/1","enable_search":true,"enable_checkout":true}` + "\n"
	badRep, err := LintACPJSONL(strings.NewReader(bad), false)
	if err != nil {
		t.Fatalf("LintACPJSONL bad: %v", err)
	}
	if badRep.OK() || badRep.Errors < 3 {
		t.Fatalf("expected multiple errors, got %+v", badRep)
	}
}

func TestLintUCPProfile(t *testing.T) {
	valid := []byte(`{
		"ucp": {
			"version": "2026-01-11",
			"services": {"dev.ucp.shopping": {"rest": {"endpoint": "https://store.example/ucp/v1"}}},
			"capabilities": [{"name": "dev.ucp.shopping.checkout", "version": "2026-01-11"}]
		},
		"payment": {"handlers": [{"id": "ap2_vc", "type": "delegated_mandate"}]}
	}`)
	rep, err := LintUCPProfile(valid)
	if err != nil {
		t.Fatalf("LintUCPProfile: %v", err)
	}
	if !rep.OK() {
		t.Fatalf("expected OK, got %+v", rep)
	}

	badRep, _ := LintUCPProfile([]byte(`{"ucp":{}}`))
	if badRep.OK() {
		t.Fatalf("expected empty ucp block to fail")
	}
}
