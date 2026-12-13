// Package lint provides a standalone, stdlib-only Apache-2.0 validator for
// ACP product feeds (.jsonl/.jsonl.gz/.csv/.csv.gz) and UCP discovery profiles
// (/.well-known/ucp).
//
// Architectural boundary: imports ONLY lint/... and Go stdlib.
package lint

import (
	"bufio"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Severity classifies a lint finding.
type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
)

// Finding is one validation issue in a feed item or UCP profile.
type Finding struct {
	Location string   `json:"location"`
	Code     string   `json:"code"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
}

// Report summarises a lint run.
type Report struct {
	Target       string    `json:"target"`
	ItemsChecked int       `json:"items_checked"`
	Errors       int       `json:"errors"`
	Warnings     int       `json:"warnings"`
	Findings     []Finding `json:"findings,omitempty"`
}

// OK reports whether zero errors were found.
func (r Report) OK() bool { return r.Errors == 0 }

func (r *Report) add(loc, code string, sev Severity, msg string) {
	r.Findings = append(r.Findings, Finding{Location: loc, Code: code, Severity: sev, Message: msg})
	if sev == SeverityError {
		r.Errors++
	} else {
		r.Warnings++
	}
}

var (
	acpPriceRe    = regexp.MustCompile(`^[0-9]+(\.[0-9]{1,2})?\s+[A-Z]{3}$`)
	validAvailSet = map[string]bool{
		"in_stock":     true,
		"out_of_stock": true,
		"preorder":     true,
		"backorder":    true,
	}
)

// LintACPJSONL validates an ACP product feed in JSONL or gzipped JSONL format.
func LintACPJSONL(r io.Reader, gzipped bool) (Report, error) {
	rep := Report{Target: "acp_feed_jsonl"}
	src := r
	if gzipped {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return rep, fmt.Errorf("open gzip stream: %w", err)
		}
		defer gz.Close()
		src = gz
	}
	sc := bufio.NewScanner(src)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	seenIDs := map[string]bool{}
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		rep.ItemsChecked++
		loc := fmt.Sprintf("line:%d", lineNo)
		var item map[string]any
		if err := json.Unmarshal([]byte(line), &item); err != nil {
			rep.add(loc, "invalid_json", SeverityError, err.Error())
			continue
		}
		validateACPItem(&rep, loc, item, seenIDs)
	}
	if err := sc.Err(); err != nil {
		return rep, fmt.Errorf("read stream: %w", err)
	}
	if rep.ItemsChecked == 0 {
		rep.add("feed", "empty_feed", SeverityError, "ACP feed contains zero product records")
	}
	return rep, nil
}

// LintACPCSV validates an ACP product feed in CSV or gzipped CSV format.
func LintACPCSV(r io.Reader, gzipped bool) (Report, error) {
	rep := Report{Target: "acp_feed_csv"}
	src := r
	if gzipped {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return rep, fmt.Errorf("open gzip stream: %w", err)
		}
		defer gz.Close()
		src = gz
	}
	cr := csv.NewReader(src)
	headers, err := cr.Read()
	if err != nil {
		return rep, fmt.Errorf("read CSV header: %w", err)
	}
	seenIDs := map[string]bool{}
	rowNo := 1
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			rep.add(fmt.Sprintf("row:%d", rowNo+1), "invalid_csv", SeverityError, err.Error())
			continue
		}
		rowNo++
		rep.ItemsChecked++
		item := make(map[string]any, len(headers))
		for i, h := range headers {
			if i < len(rec) {
				v := strings.TrimSpace(rec[i])
				switch strings.ToLower(v) {
				case "true":
					item[h] = true
				case "false":
					item[h] = false
				default:
					item[h] = v
				}
			}
		}
		validateACPItem(&rep, fmt.Sprintf("row:%d", rowNo), item, seenIDs)
	}
	if rep.ItemsChecked == 0 {
		rep.add("feed", "empty_feed", SeverityError, "ACP CSV feed contains zero product rows")
	}
	return rep, nil
}

func validateACPItem(rep *Report, loc string, item map[string]any, seenIDs map[string]bool) {
	reqStr := func(field string) string {
		v, ok := item[field]
		if !ok {
			rep.add(loc, "missing_field", SeverityError, fmt.Sprintf("missing required field %q", field))
			return ""
		}
		s, ok := v.(string)
		if !ok || strings.TrimSpace(s) == "" {
			rep.add(loc, "invalid_field", SeverityError, fmt.Sprintf("field %q must be a non-empty string", field))
			return ""
		}
		return strings.TrimSpace(s)
	}

	id := reqStr("id")
	if id != "" {
		if seenIDs[id] {
			rep.add(loc, "duplicate_id", SeverityError, fmt.Sprintf("duplicate product id %q", id))
		}
		seenIDs[id] = true
	}
	reqStr("title")
	reqStr("description")
	price := reqStr("price")
	if price != "" && !acpPriceRe.MatchString(price) {
		rep.add(loc, "invalid_price_format", SeverityError, fmt.Sprintf("price %q must match '<amount> <ISO-4217>' (e.g. '999.00 INR')", price))
	}
	avail := reqStr("availability")
	if avail != "" && !validAvailSet[avail] {
		rep.add(loc, "invalid_availability", SeverityError, fmt.Sprintf("availability %q must be one of in_stock, out_of_stock, preorder, backorder", avail))
	}
	reqStr("link")

	enableSearch, hasSearch := item["enable_search"].(bool)
	enableCheckout, hasCheckout := item["enable_checkout"].(bool)
	if !hasSearch {
		rep.add(loc, "missing_field", SeverityError, `missing boolean field "enable_search"`)
	}
	if !hasCheckout {
		rep.add(loc, "missing_field", SeverityError, `missing boolean field "enable_checkout"`)
	}
	if hasSearch && hasCheckout && enableCheckout && !enableSearch {
		rep.add(loc, "checkout_without_search", SeverityWarning, "enable_checkout is true while enable_search is false")
	}
	if enableCheckout {
		tos := reqStr("seller_tos")
		if tos != "" && !strings.HasPrefix(tos, "https://") {
			rep.add(loc, "insecure_policy_url", SeverityError, "seller_tos must use https://")
		}
		priv := reqStr("seller_privacy_policy")
		if priv != "" && !strings.HasPrefix(priv, "https://") {
			rep.add(loc, "insecure_policy_url", SeverityError, "seller_privacy_policy must use https://")
		}
		reqStr("return_policy")
	}
}

// LintUCPProfile validates a /.well-known/ucp capability discovery JSON document.
func LintUCPProfile(data []byte) (Report, error) {
	rep := Report{Target: "ucp_profile", ItemsChecked: 1}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		rep.add("root", "invalid_json", SeverityError, err.Error())
		return rep, nil
	}
	ucpObj, ok := doc["ucp"].(map[string]any)
	if !ok {
		rep.add("ucp", "missing_ucp_block", SeverityError, `missing top-level "ucp" object`)
		return rep, nil
	}
	if v, ok := ucpObj["version"].(string); !ok || strings.TrimSpace(v) == "" {
		rep.add("ucp.version", "missing_version", SeverityError, `missing "ucp.version" string`)
	}
	services, ok := ucpObj["services"].(map[string]any)
	if !ok || len(services) == 0 {
		rep.add("ucp.services", "missing_services", SeverityError, `missing non-empty "ucp.services" map`)
	}
	caps, ok := ucpObj["capabilities"].([]any)
	if !ok || len(caps) == 0 {
		rep.add("ucp.capabilities", "missing_capabilities", SeverityError, `missing non-empty "ucp.capabilities" list`)
	} else {
		for i, c := range caps {
			cm, ok := c.(map[string]any)
			if !ok {
				rep.add(fmt.Sprintf("ucp.capabilities[%d]", i), "invalid_capability", SeverityError, "capability must be an object")
				continue
			}
			if name, ok := cm["name"].(string); !ok || strings.TrimSpace(name) == "" {
				rep.add(fmt.Sprintf("ucp.capabilities[%d].name", i), "missing_capability_name", SeverityError, "capability missing name")
			}
		}
	}
	if payment, ok := doc["payment"].(map[string]any); ok {
		if handlers, ok := payment["handlers"].([]any); !ok || len(handlers) == 0 {
			rep.add("payment.handlers", "empty_payment_handlers", SeverityWarning, "payment block present but handlers list is empty")
		}
	}
	return rep, nil
}
