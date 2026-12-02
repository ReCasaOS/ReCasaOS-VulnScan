package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/ReCasaOS/CasaOS-Common/external"
	"github.com/ReCasaOS/ReCasaOS-VulnScan/pkg/threat"
	"github.com/ReCasaOS/ReCasaOS-VulnScan/pkg/trivy"
)

func finding(severity, id, pkg string) trivy.Finding {
	return trivy.Finding{ID: id, Package: pkg, Installed: "1", Fixed: "2", Severity: severity}
}

var at = time.Date(2026, 11, 24, 5, 30, 0, 0, time.UTC)

func TestSummariesCounts(t *testing.T) {
	images := []Image{{ID: "sha256:1", Apps: []string{"app"}}, {ID: "sha256:2", Apps: []string{"app"}}}
	state := State{Images: map[string]ImageResult{
		"sha256:1": {ScannedAt: at, Findings: []trivy.Finding{finding(trivy.Critical, "CVE-1", "openssl"), finding(trivy.High, "CVE-2", "zlib")}},
		// the same vulnerability of the same package in the app's other image is one thing to fix
		"sha256:2": {ScannedAt: at.Add(time.Hour), Findings: []trivy.Finding{finding(trivy.Critical, "CVE-1", "openssl"), finding(trivy.High, "CVE-3", "zlib")}},
	}}

	want := []AppSummary{{App: "app", Critical: 1, High: 2, ScannedAt: at}}
	if got := Summaries(images, state, nil, nil); !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v\nwant %+v", got, want)
	}
}

func TestSummariesSkippedReason(t *testing.T) {
	images := []Image{{ID: "sha256:1", Apps: []string{"b"}}, {ID: "sha256:2", Apps: []string{"b"}}, {ID: "sha256:3", Apps: []string{"a"}}}
	state := State{Images: map[string]ImageResult{
		"sha256:1": {ScannedAt: at, OSOnly: true},
		"sha256:2": {Skipped: SkippedNoRoom},
		// sha256:3 has no result yet: no scan has run since its app was installed
	}}

	want := []AppSummary{{App: "a"}, {App: "b", ScannedAt: at, Skipped: SkippedNoRoom, OSOnly: true}}
	if got := Summaries(images, state, nil, nil); !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v\nwant %+v", got, want)
	}
}

func TestSummariesLoose(t *testing.T) {
	images := []Image{{ID: "sha256:1", Loose: []string{"byhand"}}}
	state := State{Images: map[string]ImageResult{"sha256:1": {ScannedAt: at, Findings: []trivy.Finding{finding(trivy.Critical, "CVE-1", "openssl")}}}}

	want := []AppSummary{{App: "byhand", Loose: true, Critical: 1, ScannedAt: at}}
	if got := Summaries(images, state, map[string]bool{"byhand": true}, nil); !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v\nwant %+v", got, want)
	}
}

func TestSummariesActionable(t *testing.T) {
	images := []Image{{ID: "sha256:1", Apps: []string{"critical", "critical-no-update"}}, {ID: "sha256:2", Apps: []string{"high"}}}
	state := State{Images: map[string]ImageResult{
		"sha256:1": {ScannedAt: at, Findings: []trivy.Finding{finding(trivy.Critical, "CVE-1", "openssl")}},
		"sha256:2": {ScannedAt: at, Findings: []trivy.Finding{finding(trivy.High, "CVE-2", "zlib")}},
	}}

	got := Summaries(images, state, map[string]bool{"critical": true, "high": true}, nil)
	actionable := map[string]bool{}
	for _, summary := range got {
		actionable[summary.App] = summary.Actionable
	}
	if want := map[string]bool{"critical": true, "critical-no-update": false, "high": false}; !reflect.DeepEqual(actionable, want) {
		t.Fatalf("%v, want %v", actionable, want)
	}
}

func TestDetail(t *testing.T) {
	images := []Image{{ID: "sha256:1", Apps: []string{"app"}}, {ID: "sha256:2", Apps: []string{"other"}}, {ID: "sha256:3", Loose: []string{"byhand"}}}
	state := State{Images: map[string]ImageResult{"sha256:1": {ScannedAt: at, Findings: []trivy.Finding{finding(trivy.High, "CVE-2", "zlib")}}}}

	got, found := Detail("app", images, state)
	if want := map[string]ImageResult{"sha256:1": state.Images["sha256:1"]}; !found || !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v %v", got, found)
	}
	if got, found := Detail("byhand", images, state); !found || len(got) != 1 {
		t.Fatalf("a loose container: %+v %v", got, found)
	}
	if _, found := Detail("nothing", images, state); found {
		t.Fatal("an app that is not on the box is found")
	}
}

func TestNames(t *testing.T) {
	images := []Image{
		{ID: "sha256:1", Apps: []string{"app", "other"}, Uses: []Use{
			{Owner: "app", Service: "admin", Ref: "nginx:1.27"}, {Owner: "app", Service: "web", Ref: "nginx:1.27"}, {Owner: "other", Service: "proxy", Ref: "nginx:stable"},
		}},
		// kept by a module that knew no names: nothing to say
		{ID: "sha256:2", Apps: []string{"app"}},
		{ID: "sha256:3", Loose: []string{"byhand"}, Uses: []Use{{Owner: "byhand", Ref: "redis:7"}}},
		// three services of the app on one image: two references, and one made from an id
		{ID: "sha256:4", Apps: []string{"app"}, Uses: []Use{
			{Owner: "app", Service: "old"}, {Owner: "app", Service: "web", Ref: "site:2"}, {Owner: "app", Service: "worker", Ref: "site:1"},
		}},
	}

	for app, want := range map[string]map[string][]Name{
		"app": {
			"sha256:1": {{Ref: "nginx:1.27", Services: []string{"admin", "web"}}},
			"sha256:4": {{Services: []string{"old"}}, {Ref: "site:1", Services: []string{"worker"}}, {Ref: "site:2", Services: []string{"web"}}},
		},
		// each app by its own words for the image they share
		"other":  {"sha256:1": {{Ref: "nginx:stable", Services: []string{"proxy"}}}},
		"byhand": {"sha256:3": {{Ref: "redis:7"}}},
		// an app that is not on the box
		"nothing": {},
	} {
		if got := Names(app, images); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, want %+v", app, got, want)
		}
	}

	// a loose container that bears the app's name: its reference comes after those of the
	// services, and is said once when it is one of theirs
	shared := []Image{{ID: "sha256:1", Apps: []string{"x"}, Loose: []string{"x"}, Uses: []Use{
		{Owner: "x", Ref: "nginx:1.27"}, {Owner: "x", Ref: "nginx:latest"}, {Owner: "x", Service: "web", Ref: "nginx:1.27"},
	}}}
	want := []Name{{Ref: "nginx:1.27", Services: []string{"web"}}, {Ref: "nginx:latest"}}
	if got := Names("x", shared)["sha256:1"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v, want %+v", got, want)
	}
}

// appManagement stands in for AppManagement: it answers the two reads, to internal requests only.
func appManagement(t *testing.T, operations, grid string) (runtimePath string) {
	t.Helper()
	runtimePath = t.TempDir()
	mux := http.NewServeMux()
	answer := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Internal s3cret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(body))
		}
	}
	mux.HandleFunc("/v2/app_management/operations", answer(operations))
	mux.HandleFunc("/v2/app_management/web/appgrid", answer(grid))
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	for name, content := range map[string]string{external.InternalSecretFilename: "s3cret", external.AppManageURLFilename: server.URL} {
		if err := os.WriteFile(filepath.Join(runtimePath, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	return runtimePath
}

func TestAppManagementBusy(t *testing.T) {
	for body, want := range map[string]bool{
		`{"operations":[],"os_upgrade_open":false}`:                                    false,
		`{"operations":[{"app":"nextcloud","kind":"backup"}],"os_upgrade_open":false}`: true,
		`{"operations":[],"os_upgrade_open":true}`:                                     true,
	} {
		am := AppManagement{RuntimePath: appManagement(t, body, `{}`)}
		if busy, err := am.Busy(context.Background()); err != nil || busy != want {
			t.Errorf("%s: %v, err %v; want %v", body, busy, err, want)
		}
	}
}

func TestAppManagementUpdates(t *testing.T) {
	// an update the Update button would apply; a newer version of a pinned tag, which is said
	// only and nothing applies; nothing; and never checked
	grid := `{"data":[
	 {"name":"same-tag","update_available":true},
	 {"name":"pinned","update_available":false,"newer_tags":[{"image":"postgres:16"}]},
	 {"name":"current","update_available":false},
	 {"name":"unchecked"}]}`
	am := AppManagement{RuntimePath: appManagement(t, `{}`, grid)}

	updates, err := am.Updates(context.Background())
	want := map[string]bool{"same-tag": true, "pinned": false, "current": false, "unchecked": false}
	if err != nil || !reflect.DeepEqual(updates, want) {
		t.Fatalf("%v, err %v; want %v", updates, err, want)
	}
}

func TestAppManagementDown(t *testing.T) {
	am := AppManagement{RuntimePath: t.TempDir()} // no address file: the service is not there
	if _, err := am.Busy(context.Background()); err == nil {
		t.Error("Busy: no error")
	}
	if _, err := am.Updates(context.Background()); err == nil {
		t.Error("Updates: no error")
	}
}

// kevLists is the lists of exploited vulnerabilities a test needs: the ids in KEV, and the scores.
func kevLists(kev []string, epss map[string]float32) *threat.Lists {
	l := &threat.Lists{KEV: map[string]threat.KEVEntry{}, EPSS: epss}
	for _, id := range kev {
		l.KEV[id] = threat.KEVEntry{}
	}
	return l
}

// A high that attackers already exploit is something to do, as a critical is.
func TestExploitedHighMakesActionable(t *testing.T) {
	images := []Image{{ID: "sha256:1", Apps: []string{"a"}}}
	state := State{Images: map[string]ImageResult{"sha256:1": {ScannedAt: at, Findings: []trivy.Finding{finding(trivy.High, "CVE-2024-0001", "zlib")}}}}

	got := Summaries(images, state, map[string]bool{"a": true}, kevLists([]string{"CVE-2024-0001"}, nil))
	if len(got) != 1 || !got[0].Actionable || got[0].Exploited != 1 || got[0].Critical != 0 || got[0].High != 1 {
		t.Fatalf("%+v", got)
	}
}

// EPSS only sorts: a likely exploit that no one is seen exploiting lights no badge.
func TestEPSSDoesNotMakeActionable(t *testing.T) {
	images := []Image{{ID: "sha256:1", Apps: []string{"a"}}}
	state := State{Images: map[string]ImageResult{"sha256:1": {ScannedAt: at, Findings: []trivy.Finding{finding(trivy.High, "CVE-2024-0001", "zlib")}}}}

	got := Summaries(images, state, map[string]bool{"a": true}, kevLists(nil, map[string]float32{"CVE-2024-0001": 0.99}))
	if len(got) != 1 || got[0].Actionable || got[0].Exploited != 0 || got[0].EPSSMax != 0.99 {
		t.Fatalf("%+v", got)
	}
}

func TestSummaryCountsExploitedAndEPSSMax(t *testing.T) {
	images := []Image{{ID: "sha256:1", Apps: []string{"a"}}, {ID: "sha256:2", Apps: []string{"a"}}}
	state := State{Images: map[string]ImageResult{
		"sha256:1": {ScannedAt: at, Findings: []trivy.Finding{
			finding(trivy.Critical, "CVE-2024-0001", "openssl"), finding(trivy.High, "CVE-2024-0002", "zlib"), finding(trivy.High, "CVE-2024-0003", "curl"),
		}},
		// an exploited vulnerability is one, whatever the number of images and packages that have it:
		// as many as the alert says
		"sha256:2": {ScannedAt: at, Findings: []trivy.Finding{finding(trivy.Critical, "CVE-2024-0001", "openssl"), finding(trivy.High, "CVE-2024-0002", "libz")}},
	}}
	l := kevLists([]string{"CVE-2024-0001", "CVE-2024-0002"}, map[string]float32{"CVE-2024-0002": 0.2, "CVE-2024-0003": 0.7})

	got := Summaries(images, state, nil, l)
	want := []AppSummary{{App: "a", Critical: 1, High: 3, Exploited: 2, EPSSMax: 0.7, ScannedAt: at}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v\nwant %+v", got, want)
	}
}

// A box with no lists (turned off, or not downloaded yet) shows what it showed before them.
func TestNoListsBehavesAsToday(t *testing.T) {
	images := []Image{{ID: "sha256:1", Apps: []string{"a"}}, {ID: "sha256:2", Apps: []string{"b"}}}
	state := State{Images: map[string]ImageResult{
		"sha256:1": {ScannedAt: at, Findings: []trivy.Finding{finding(trivy.Critical, "CVE-2024-0001", "openssl")}},
		"sha256:2": {ScannedAt: at, Findings: []trivy.Finding{finding(trivy.High, "CVE-2024-0002", "zlib")}},
	}}

	got := Summaries(images, state, map[string]bool{"a": true, "b": true}, nil)
	want := []AppSummary{{App: "a", Critical: 1, Actionable: true, ScannedAt: at}, {App: "b", High: 1, ScannedAt: at}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v\nwant %+v", got, want)
	}
}
