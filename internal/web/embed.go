package web

import (
	"compress/gzip"
	"embed"
	"html/template"
	"io"
	"net/http"
	"strconv"
	"strings"
)

func (s *Server) writeDashboardHTML(w http.ResponseWriter, r *http.Request, html string) {
	if s.dashboardCredential().hasSession(r) {
		w.Header().Set("Referrer-Policy", "same-origin")
		html = strings.Replace(html, "<!-- dashboard-session -->", `<form method="post"><button type="submit" name="action" value="sign-out">Sign out</button></form>`, 1)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	var out io.Writer = w
	if r.URL.Path == "/intel" {
		w.Header().Add("Vary", "Accept-Encoding")
		if acceptsDashboardGzip(r.Header.Values("Accept-Encoding")) {
			w.Header().Set("Content-Encoding", "gzip")
			if r.Method == http.MethodHead {
				return
			}
			zip, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
			defer zip.Close()
			out = zip
		}
	}
	if s.geo != nil && s.geo.mmdb.usesDBIPCityLite() {
		before, after, ok := strings.Cut(html, "<!-- geoip-attribution -->")
		if ok {
			_, _ = io.WriteString(out, before)
			_, _ = io.WriteString(out, `<footer><small><a href="https://db-ip.com" rel="noreferrer">IP Geolocation by DB-IP</a></small></footer>`)
			_, _ = io.WriteString(out, after)
			return
		}
	}
	_, _ = io.WriteString(out, html)
}

func acceptsDashboardGzip(headers []string) bool {
	for _, header := range headers {
		for _, entry := range strings.Split(header, ",") {
			coding, parameter, hasParameter := strings.Cut(entry, ";")
			if !strings.EqualFold(strings.TrimSpace(coding), "gzip") {
				continue
			}
			if !hasParameter {
				return true
			}
			name, value, found := strings.Cut(strings.TrimSpace(parameter), "=")
			q, err := strconv.ParseFloat(value, 64)
			return found && name == "q" && err == nil && q > 0 && q <= 1
		}
	}
	return false
}

//go:embed canary-panel.html
var canaryPanelHTML string

//go:embed index.html
var indexHTML string

//go:embed intel.html
var intelHTML string

//go:embed sign-in.html
var signInFS embed.FS

var signInPage = template.Must(template.ParseFS(signInFS, "sign-in.html"))

//go:embed themes.css
var themesCSS []byte

//go:embed cobe-globe.js
var cobeGlobeJS []byte

//go:embed cobe-boot.js
var cobeBootJS []byte

//go:embed sensor-activity.js
var sensorActivityJS []byte

//go:embed intel-research.js
var intelResearchJS []byte

//go:embed intel-review.js
var intelReviewJS []byte

//go:embed vendor/vis-network.min.js
var visNetworkJS []byte

// cobe.esm.js is the vendored globe engine (see the file header for
// provenance). Serving it locally keeps the dashboard functional on
// air-gapped / egress-filtered networks and removes the esm.sh CDN from
// the supply chain of an authenticated page.
//
//go:embed vendor/cobe.esm.js
var cobeESMJS []byte

// Brand assets. logo.svg is the scalable mark (also inlined into the sidebar
// chip); favicon.ico carries 7 sizes (16-256) so browsers and bookmark bars pick
// their own; logo-180.png is the apple-touch / share-card raster.
//
//go:embed logo.svg
var logoSVG []byte

//go:embed favicon.ico
var faviconICO []byte

//go:embed logo-180.png
var logo180PNG []byte

// Self-hosted typography: the latin subsets of the six families themes.css
// resolves, plus the generated fonts.css that declares them. Vendored for the
// same reason as cobe.esm.js — the dashboards must render identically on an
// air-gapped host, and every page load was otherwise a request to two Google
// hosts that the CSP had to whitelist. Refresh with scripts/fetch-fonts.sh.
//
//go:embed fonts/fonts.css fonts/*.woff2
var fontsFS embed.FS
