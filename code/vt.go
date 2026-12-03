package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

// vtBase is the VirusTotal API v3 endpoint (a variable for tests).
var vtBase = "https://www.virustotal.com/api/v3"

type vtStats struct {
	Malicious  int `json:"malicious"`
	Suspicious int `json:"suspicious"`
	Harmless   int `json:"harmless"`
	Undetected int `json:"undetected"`
	Timeout    int `json:"timeout"`
}

func (s vtStats) total() int {
	return s.Malicious + s.Suspicious + s.Harmless + s.Undetected + s.Timeout
}

type vtEngine struct {
	Category string `json:"category"`
	Result   string `json:"result"`
}

type vtAttributes struct {
	Stats        vtStats             `json:"last_analysis_stats"`
	Results      map[string]vtEngine `json:"last_analysis_results"`
	Reputation   int                 `json:"reputation"`
	Categories   map[string]string   `json:"categories"`
	LastAnalysis int64               `json:"last_analysis_date"`
	Votes        struct {
		Harmless  int `json:"harmless"`
		Malicious int `json:"malicious"`
	} `json:"total_votes"`
	Tags []string `json:"tags"`
	// URL
	Title       string `json:"title"`
	FinalURL    string `json:"last_final_url"`
	HTTPCode    int    `json:"last_http_response_code"`
	TimesSubmit int    `json:"times_submitted"`
	FirstSubmit int64  `json:"first_submission_date"`
	// domain
	Registrar    string `json:"registrar"`
	CreationDate int64  `json:"creation_date"`
	// IP
	Country string `json:"country"`
	ASN     int    `json:"asn"`
	ASOwner string `json:"as_owner"`
	Network string `json:"network"`
}

type vtObject struct {
	Kind       string       `json:"kind"` // url, domain, ip
	ID         string       `json:"id"`
	Link       string       `json:"link"`
	Attributes vtAttributes `json:"attributes"`
	Error      string       `json:"error,omitempty"`
}

type vtClient struct {
	key  string
	http *http.Client
}

func (c *vtClient) do(ctx context.Context, method, path string, form url.Values, out any) (int, error) {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, vtBase+path, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("x-apikey", c.key)
	req.Header.Set("Accept", "application/json")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		json.Unmarshal(b, &e)
		msg := e.Error.Message
		switch resp.StatusCode {
		case 401:
			msg = "wrong API key (" + msg + ")"
		case 429:
			msg = "quota exceeded – public API allows 4 requests/minute (" + msg + ")"
		}
		return resp.StatusCode, fmt.Errorf("VirusTotal %d %s: %s", resp.StatusCode, e.Error.Code, msg)
	}
	return resp.StatusCode, json.Unmarshal(b, out)
}

type vtEnvelope struct {
	Data struct {
		ID         string       `json:"id"`
		Attributes vtAttributes `json:"attributes"`
	} `json:"data"`
}

// vtTargets turns the argument into the URL to check and the host to report.
func vtTargets(arg string) (urlStr, host string, isIP bool, err error) {
	if a, err := netip.ParseAddr(arg); err == nil {
		return "http://" + arg + "/", a.String(), true, nil
	}
	ep, err := parseEndpoint(arg, 443)
	if err != nil {
		return "", "", false, err
	}
	if !strings.Contains(arg, "://") && !strings.Contains(arg, ":") {
		ep.Scheme, ep.Port = "http", 80 // bare domain: let VirusTotal normalise
	}
	_, ipErr := netip.ParseAddr(ep.Host)
	return ep.URL(), ep.Host, ipErr == nil, nil
}

func runVT(ctx context.Context, cfg *Config, st *style) error {
	u, host, isIP, err := vtTargets(cfg.Targets[0])
	if err != nil {
		return err
	}
	c := &vtClient{key: cfg.VTKey, http: &http.Client{Timeout: 30 * time.Second}}

	urlObj, err := vtURLReport(ctx, c, u, st, cfg)
	if err != nil {
		return err
	}
	hostObj := vtObject{Kind: "domain", ID: host, Link: "https://www.virustotal.com/gui/domain/" + host}
	path := "/domains/" + url.PathEscape(host)
	if isIP {
		hostObj.Kind, hostObj.Link = "ip", "https://www.virustotal.com/gui/ip-address/"+host
		path = "/ip_addresses/" + url.PathEscape(host)
	}
	var env vtEnvelope
	if _, err := c.do(ctx, "GET", path, nil, &env); err != nil {
		hostObj.Error = err.Error()
	} else {
		hostObj.Attributes = env.Data.Attributes
	}

	if cfg.JSON {
		return emitJSON(os.Stdout, cfg, map[string]vtObject{"url": urlObj, hostObj.Kind: hostObj})
	}
	if cfg.CSV {
		fmt.Println("kind,id,malicious,suspicious,harmless,undetected,reputation,last_analysis,error")
		for _, o := range []vtObject{urlObj, hostObj} {
			a := o.Attributes
			fmt.Println(csvLine(o.Kind, o.ID, fmt.Sprint(a.Stats.Malicious), fmt.Sprint(a.Stats.Suspicious),
				fmt.Sprint(a.Stats.Harmless), fmt.Sprint(a.Stats.Undetected), fmt.Sprint(a.Reputation), unixDate(a.LastAnalysis), o.Error))
		}
		return nil
	}
	printVT(st, urlObj)
	printVT(st, hostObj)
	return nil
}

// vtURLReport fetches the URL report; unknown URLs are submitted and the
// analysis is polled (public API: 4 requests/minute, so polls are spaced).
func vtURLReport(ctx context.Context, c *vtClient, u string, st *style, cfg *Config) (vtObject, error) {
	id := base64.RawURLEncoding.EncodeToString([]byte(u))
	sum := sha256.Sum256([]byte(u))
	obj := vtObject{Kind: "url", ID: u, Link: "https://www.virustotal.com/gui/url/" + hex.EncodeToString(sum[:])}
	var env vtEnvelope
	code, err := c.do(ctx, "GET", "/urls/"+id, nil, &env)
	if err == nil {
		obj.Attributes = env.Data.Attributes
		return obj, nil
	}
	if code != 404 {
		return obj, err
	}
	// not known yet: submit
	var sub struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if _, err := c.do(ctx, "POST", "/urls", url.Values{"url": {u}}, &sub); err != nil {
		return obj, err
	}
	if !cfg.JSON && !cfg.CSV {
		fmt.Fprintln(os.Stderr, st.e(cDim, "URL not known to VirusTotal yet: submitted, waiting for the analysis…"))
	}
	var an struct {
		Data struct {
			Attributes struct {
				Status  string              `json:"status"`
				Stats   vtStats             `json:"stats"`
				Results map[string]vtEngine `json:"results"`
				Date    int64               `json:"date"`
			} `json:"attributes"`
		} `json:"data"`
	}
	for i := 0; i < 8; i++ {
		select {
		case <-ctx.Done():
			return obj, ctx.Err()
		case <-time.After(15 * time.Second):
		}
		if _, err := c.do(ctx, "GET", "/analyses/"+url.PathEscape(sub.Data.ID), nil, &an); err != nil {
			return obj, err
		}
		if an.Data.Attributes.Status == "completed" {
			a := an.Data.Attributes
			obj.Attributes.Stats, obj.Attributes.Results, obj.Attributes.LastAnalysis = a.Stats, a.Results, a.Date
			return obj, nil
		}
	}
	obj.Error = "analysis still queued; run again later"
	return obj, nil
}

func unixDate(t int64) string {
	if t <= 0 {
		return ""
	}
	return time.Unix(t, 0).UTC().Format("2006-01-02 15:04 UTC")
}

func printVT(st *style, o vtObject) {
	row := func(k, v string) {
		if v != "" {
			fmt.Printf("  %s %s\n", st.c(cDim, fmt.Sprintf("%-12s", k)), v)
		}
	}
	fmt.Printf("%s %s %s\n", st.c(cBold, "VirusTotal"), st.c(cDim, o.Kind), st.c(cCyan+cBold, o.ID))
	if o.Error != "" && o.Attributes.Stats.total() == 0 {
		row("error", st.c(cRed, o.Error))
		fmt.Println()
		return
	}
	a := o.Attributes
	s := a.Stats
	verdict := st.c(cGreen+cBold, "CLEAN")
	switch {
	case s.Malicious > 0:
		verdict = st.c(cRed+cBold, fmt.Sprintf("MALICIOUS (%d/%d engines)", s.Malicious, s.total()))
	case s.Suspicious > 0:
		verdict = st.c(cYellow+cBold, fmt.Sprintf("SUSPICIOUS (%d/%d engines)", s.Suspicious, s.total()))
	case s.total() == 0:
		verdict = st.c(cGray, "no analysis yet")
	}
	row("verdict", verdict)
	row("detections", fmt.Sprintf("malicious %s · suspicious %s · harmless %d · undetected %d · timeout %d",
		st.c(map[bool]string{true: cRed, false: ""}[s.Malicious > 0], fmt.Sprint(s.Malicious)),
		st.c(map[bool]string{true: cYellow, false: ""}[s.Suspicious > 0], fmt.Sprint(s.Suspicious)),
		s.Harmless, s.Undetected, s.Timeout))
	rep := fmt.Sprint(a.Reputation)
	if a.Reputation < 0 {
		rep = st.c(cRed, rep)
	}
	row("reputation", fmt.Sprintf("%s  (community votes +%d / -%d)", rep, a.Votes.Harmless, a.Votes.Malicious))
	row("last scan", unixDate(a.LastAnalysis))
	row("first seen", unixDate(a.FirstSubmit))
	row("final url", a.FinalURL)
	if a.HTTPCode > 0 {
		row("http code", fmt.Sprint(a.HTTPCode))
	}
	row("title", a.Title)
	row("registrar", a.Registrar)
	row("created", unixDate(a.CreationDate))
	if a.ASN > 0 {
		row("network", fmt.Sprintf("AS%d %s  %s", a.ASN, a.ASOwner, a.Network))
	}
	row("country", a.Country)
	var cats []string
	for k, v := range a.Categories {
		cats = append(cats, v+" ("+k+")")
	}
	sort.Strings(cats)
	if len(cats) > 4 {
		cats = append(cats[:4], fmt.Sprintf("+%d more", len(cats)-4))
	}
	row("categories", strings.Join(cats, ", "))
	row("tags", strings.Join(a.Tags, ", "))
	var flagged []string
	for eng, r := range a.Results {
		if r.Category == "malicious" || r.Category == "suspicious" {
			col := cYellow
			if r.Category == "malicious" {
				col = cRed
			}
			flagged = append(flagged, eng+": "+st.c(col, orDefault(r.Result, r.Category)))
		}
	}
	sort.Strings(flagged)
	for i, f := range flagged {
		row(map[bool]string{true: "flagged by", false: ""}[i == 0], f)
	}
	if o.Error != "" {
		row("note", st.c(cYellow, o.Error))
	}
	row("report", st.c(cBlue, o.Link))
	fmt.Println()
}
