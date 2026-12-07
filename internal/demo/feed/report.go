package feed

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
)

// pushIDRe is the format of a push id: quarantine.newID is idBytes (8) random
// bytes, hex encoded. Nothing else may reach the file system: no separators,
// no dots, no length games.
var pushIDRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

// maxReport caps what is read of a SARIF report.
const maxReport = 1 << 20

type reportState int

const (
	reportReady   reportState = iota // read and decoded
	reportMissing                    // no file yet (or half written): worth waiting for
	reportNone                       // will never yield anything: publish empty
)

// sarifDoc is the part of a SARIF report the feed reads.
type sarifDoc struct {
	Runs []struct {
		Results []struct {
			RuleID     string `json:"ruleId"`
			Properties struct {
				Severity string `json:"severity"`
			} `json:"properties"`
			Suppressions []json.RawMessage `json:"suppressions"`
		} `json:"results"`
	} `json:"runs"`
}

// readReport reads <dir>/<pushID>.sarif.json and returns the sorted unique
// known rule ids of its unsuppressed results and their severity counts.
func readReport(dir, pushID string, known func(string) bool) (rules []string, sev map[string]int, st reportState) {
	if !pushIDRe.MatchString(pushID) {
		return nil, nil, reportNone
	}
	fh, err := os.Open(filepath.Join(dir, pushID+".sarif.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, reportMissing
		}
		return nil, nil, reportNone
	}
	defer fh.Close()
	b, err := io.ReadAll(io.LimitReader(fh, maxReport+1))
	if err != nil {
		return nil, nil, reportNone
	}
	if len(b) > maxReport {
		return nil, nil, reportNone
	}
	var doc sarifDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		// Possibly caught mid-write: the report is not truncated atomically.
		return nil, nil, reportMissing
	}
	seen := map[string]bool{}
	sev = map[string]int{}
	enum := severities()
	for _, run := range doc.Runs {
		for _, r := range run.Results {
			if len(r.Suppressions) > 0 {
				continue
			}
			if known(r.RuleID) {
				seen[r.RuleID] = true
			}
			if enum[r.Properties.Severity] {
				sev[r.Properties.Severity]++
			}
		}
	}
	rules = make([]string, 0, len(seen))
	for id := range seen {
		rules = append(rules, id)
	}
	sort.Strings(rules)
	return rules, sev, reportReady
}
