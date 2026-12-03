package main

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/csv"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/html"
)

const maxResources = 300

type statsResource struct {
	Type     string  `json:"type"`
	URL      string  `json:"url"`
	Status   int     `json:"status,omitempty"`
	Bytes    int64   `json:"bytes"` // bytes on the wire (body, possibly compressed)
	TTFBMs   float64 `json:"ttfb_ms"`
	TimeMs   float64 `json:"time_ms"`
	Error    string  `json:"error,omitempty"`
	MimeType string  `json:"content_type,omitempty"`
}

type statsTypeSummary struct {
	Type      string  `json:"type"`
	Count     int     `json:"count"`
	Failed    int     `json:"failed"`
	Bytes     int64   `json:"bytes"`
	SlowestMs float64 `json:"slowest_ms"`
}

type statsReport struct {
	URL          string             `json:"url"`
	FinalURL     string             `json:"final_url"`
	Redirects    int                `json:"redirects"`
	Status       string             `json:"status"`
	Proto        string             `json:"protocol"`
	TLS          string             `json:"tls,omitempty"`
	Server       string             `json:"server,omitempty"`
	RemoteAddr   string             `json:"remote_address,omitempty"`
	DNSMs        float64            `json:"dns_ms"`
	ConnectMs    float64            `json:"connect_ms"`
	TLSMs        float64            `json:"tls_ms"`
	HeaderMs     float64            `json:"header_ms"` // time to first byte
	HTMLMs       float64            `json:"html_ms"`   // whole HTML document received
	HeaderBytes  int                `json:"header_bytes"`
	HTMLBytes    int                `json:"html_bytes"`
	HTMLTransfer int64              `json:"html_transfer_bytes"`
	Encoding     string             `json:"content_encoding,omitempty"`
	HeadBytes    int                `json:"head_bytes"`
	BodyBytes    int                `json:"body_bytes"`
	InlineJS     int                `json:"inline_script_bytes"`
	InlineCSS    int                `json:"inline_style_bytes"`
	Title        string             `json:"title,omitempty"`
	Threads      int                `json:"threads"`
	Summary      []statsTypeSummary `json:"summary"`
	Requests     int                `json:"requests"`
	TotalBytes   int64              `json:"total_bytes"`
	TotalMs      float64            `json:"page_load_ms"`
	Resources    []statsResource    `json:"resources"`
}

type phaseTrace struct {
	mu                                     sync.Mutex
	dnsStart, dnsDone, connStart, connDone time.Time
	tlsStart, tlsDone, firstByte           time.Time
	remote                                 string
}

func (p *phaseTrace) trace() *httptrace.ClientTrace {
	set := func(t *time.Time) { p.mu.Lock(); *t = time.Now(); p.mu.Unlock() }
	return &httptrace.ClientTrace{
		DNSStart:             func(httptrace.DNSStartInfo) { set(&p.dnsStart) },
		DNSDone:              func(httptrace.DNSDoneInfo) { set(&p.dnsDone) },
		ConnectStart:         func(string, string) { set(&p.connStart) },
		ConnectDone:          func(string, string, error) { set(&p.connDone) },
		TLSHandshakeStart:    func() { set(&p.tlsStart) },
		TLSHandshakeDone:     func(tls.ConnectionState, error) { set(&p.tlsDone) },
		GotFirstResponseByte: func() { set(&p.firstByte) },
		GotConn: func(i httptrace.GotConnInfo) {
			p.mu.Lock()
			if i.Conn != nil {
				p.remote = i.Conn.RemoteAddr().String()
			}
			p.mu.Unlock()
		},
	}
}

func span(a, b time.Time) float64 {
	if a.IsZero() || b.IsZero() || b.Before(a) {
		return 0
	}
	return ms(b.Sub(a))
}

func runStats(ctx context.Context, cfg *Config, st *style) error {
	ep, err := parseEndpoint(cfg.Stats, 443)
	if err != nil {
		return err
	}
	timeout := cfg.Timeout
	if !cfg.timeoutSet {
		timeout = 30 * time.Second
	}
	dialer := &net.Dialer{Timeout: min(timeout, 10*time.Second)}
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         dialer.DialContext,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: min(timeout, 10*time.Second),
		MaxIdleConnsPerHost: 8,
		MaxConnsPerHost:     max(cfg.Threads, 2),
		DisableCompression:  true, // we want the real transfer size
	}
	defer tr.CloseIdleConnections()
	redirects := 0
	client := &http.Client{Transport: tr, Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			redirects = len(via)
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			return nil
		}}

	rep := statsReport{URL: ep.URL(), Threads: cfg.Threads}
	start := time.Now()
	pt := &phaseTrace{}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, pt.trace()), "GET", rep.URL, nil)
	if err != nil {
		return err
	}
	setBrowserHeaders(req)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	headersAt := time.Now()
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	htmlAt := time.Now()
	if err != nil {
		return fmt.Errorf("reading page: %w", err)
	}
	rep.FinalURL = resp.Request.URL.String()
	rep.Redirects = redirects
	rep.Status = resp.Status
	rep.Proto = resp.Proto
	if resp.TLS != nil {
		rep.TLS = tlsVersionNames[resp.TLS.Version]
	}
	rep.Server = resp.Header.Get("Server")
	rep.RemoteAddr = pt.remote
	rep.DNSMs = span(pt.dnsStart, pt.dnsDone)
	rep.ConnectMs = span(pt.connStart, pt.connDone)
	rep.TLSMs = span(pt.tlsStart, pt.tlsDone)
	if !pt.firstByte.IsZero() {
		rep.HeaderMs = span(start, pt.firstByte)
	} else {
		rep.HeaderMs = span(start, headersAt)
	}
	rep.HTMLMs = span(start, htmlAt)
	rep.HeaderBytes = len(resp.Proto) + len(resp.Status) + 3
	for k, vs := range resp.Header {
		for _, v := range vs {
			rep.HeaderBytes += len(k) + len(v) + 4
		}
	}
	rep.HTMLTransfer = int64(len(raw))
	rep.Encoding = resp.Header.Get("Content-Encoding")
	body := decodeBody(raw, rep.Encoding)
	rep.HTMLBytes = len(body)

	base := resp.Request.URL
	var refs []statsResource
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "html") || bytes.Contains(body[:min(len(body), 1024)], []byte("<")) {
		refs = parseHTMLStats(body, base, &rep)
	}

	// fetch resources in parallel (--threads)
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < cfg.Threads; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				refs[i] = fetchResource(ctx, client, refs[i])
			}
		}()
	}
	var prog *progress
	if st.progress && !cfg.JSON && !cfg.CSV && len(refs) > 0 {
		prog = newProgress(st, len(refs), false, nil)
		prog.run()
	}
feed:
	for i := range refs {
		select {
		case jobs <- i:
			if prog != nil {
				prog.done.Add(1)
			}
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	if prog != nil {
		prog.finish()
	}
	rep.TotalMs = span(start, time.Now())
	rep.Resources = refs
	rep.Requests = 1 + len(refs)
	rep.TotalBytes = rep.HTMLTransfer
	byType := map[string]*statsTypeSummary{}
	for _, r := range refs {
		s := byType[r.Type]
		if s == nil {
			s = &statsTypeSummary{Type: r.Type}
			byType[r.Type] = s
		}
		s.Count++
		s.Bytes += r.Bytes
		rep.TotalBytes += r.Bytes
		if r.Error != "" || r.Status >= 400 {
			s.Failed++
		}
		s.SlowestMs = max(s.SlowestMs, r.TimeMs)
	}
	for _, t := range []string{"img", "css", "js", "font", "icon", "other"} {
		if s := byType[t]; s != nil {
			rep.Summary = append(rep.Summary, *s)
		}
	}

	switch {
	case cfg.JSON:
		return emitJSON(os.Stdout, cfg, rep)
	case cfg.CSV:
		w := csv.NewWriter(os.Stdout)
		w.Write([]string{"type", "url", "status", "bytes", "ttfb_ms", "time_ms", "error"})
		w.Write([]string{"html", rep.FinalURL, fmt.Sprint(resp.StatusCode), fmt.Sprint(rep.HTMLTransfer),
			fmt.Sprint(rep.HeaderMs), fmt.Sprint(rep.HTMLMs), ""})
		for _, r := range refs {
			w.Write([]string{r.Type, r.URL, fmt.Sprint(r.Status), fmt.Sprint(r.Bytes), fmt.Sprint(r.TTFBMs), fmt.Sprint(r.TimeMs), r.Error})
		}
		w.Flush()
		return w.Error()
	}
	printStats(st, rep)
	return nil
}

func setBrowserHeaders(req *http.Request) {
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; alleria/"+version+")")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	req.Header.Set("Accept-Encoding", "gzip, deflate")
}

func decodeBody(raw []byte, enc string) []byte {
	var r io.Reader
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return raw
		}
		r = zr
	case "deflate":
		r = flate.NewReader(bytes.NewReader(raw))
	default:
		return raw
	}
	b, err := io.ReadAll(io.LimitReader(r, 64<<20))
	if err != nil && len(b) == 0 {
		return raw
	}
	return b
}

// parseHTMLStats measures <head>/<body>, inline code and collects linked
// images, stylesheets, scripts, fonts and icons.
func parseHTMLStats(body []byte, base *url.URL, rep *statsReport) []statsResource {
	z := html.NewTokenizer(bytes.NewReader(body))
	offset := 0
	headStart, headEnd, bodyStart, bodyEnd := -1, -1, -1, -1
	inScript, inStyle, inTitle := false, false, false
	seen := map[string]bool{}
	var out []statsResource
	add := func(typ, ref string) {
		ref = strings.TrimSpace(ref)
		if ref == "" || strings.HasPrefix(ref, "data:") || strings.HasPrefix(ref, "javascript:") || strings.HasPrefix(ref, "#") {
			return
		}
		u, err := base.Parse(ref)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return
		}
		u.Fragment = ""
		s := u.String()
		if seen[s] || len(out) >= maxResources {
			return
		}
		seen[s] = true
		out = append(out, statsResource{Type: typ, URL: s})
	}
	for {
		tt := z.Next()
		n := len(z.Raw())
		if tt == html.ErrorToken {
			break
		}
		name, hasAttr := z.TagName()
		tag := string(name)
		attrs := map[string]string{}
		for hasAttr {
			var k, v []byte
			k, v, hasAttr = z.TagAttr()
			attrs[string(k)] = string(v)
		}
		switch tt {
		case html.StartTagToken, html.SelfClosingTagToken:
			switch tag {
			case "head":
				if headStart < 0 {
					headStart = offset
				}
			case "body":
				if bodyStart < 0 {
					bodyStart = offset
				}
			case "base":
				if h := attrs["href"]; h != "" {
					if u, err := base.Parse(h); err == nil {
						base = u
					}
				}
			case "img":
				if attrs["src"] != "" {
					add("img", attrs["src"])
				} else if ss := attrs["srcset"]; ss != "" {
					add("img", firstSrcset(ss))
				}
			case "source":
				if ss := attrs["srcset"]; ss != "" {
					add("img", firstSrcset(ss))
				}
			case "script":
				if attrs["src"] != "" {
					add("js", attrs["src"])
				} else {
					inScript = true
				}
			case "style":
				inStyle = true
			case "title":
				inTitle = true
			case "link":
				rel := strings.ToLower(attrs["rel"])
				as := strings.ToLower(attrs["as"])
				switch {
				case strings.Contains(rel, "stylesheet"):
					add("css", attrs["href"])
				case strings.Contains(rel, "icon"):
					add("icon", attrs["href"])
				case (rel == "preload" || rel == "modulepreload") && as == "font":
					add("font", attrs["href"])
				case rel == "modulepreload" || (rel == "preload" && as == "script"):
					add("js", attrs["href"])
				case rel == "preload" && as == "style":
					add("css", attrs["href"])
				case rel == "preload" && as == "image":
					add("img", attrs["href"])
				}
			}
		case html.EndTagToken:
			switch tag {
			case "head":
				headEnd = offset + n
			case "body":
				bodyEnd = offset + n
			case "script":
				inScript = false
			case "style":
				inStyle = false
			case "title":
				inTitle = false
			}
		case html.TextToken:
			switch {
			case inScript:
				rep.InlineJS += n
			case inStyle:
				rep.InlineCSS += n
			case inTitle && rep.Title == "":
				rep.Title = clean(html.UnescapeString(string(z.Raw())), 80)
			}
		}
		offset += n
	}
	if headStart >= 0 {
		if headEnd < 0 {
			headEnd = max(bodyStart, headStart)
		}
		rep.HeadBytes = max(headEnd-headStart, 0)
	}
	if bodyStart >= 0 {
		if bodyEnd < 0 {
			bodyEnd = len(body)
		}
		rep.BodyBytes = max(bodyEnd-bodyStart, 0)
	}
	return out
}

func firstSrcset(s string) string {
	for _, part := range strings.Split(s, ",") {
		if f := strings.Fields(part); len(f) > 0 {
			return f[0]
		}
	}
	return ""
}

func fetchResource(ctx context.Context, client *http.Client, r statsResource) statsResource {
	pt := &phaseTrace{}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, pt.trace()), "GET", r.URL, nil)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	setBrowserHeaders(req)
	req.Header.Set("Accept", "*/*")
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		r.Error = shortErr(err)
		r.TimeMs = span(start, time.Now())
		return r
	}
	n, err := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	r.TimeMs = span(start, time.Now())
	r.TTFBMs = span(start, pt.firstByte)
	r.Status = resp.StatusCode
	r.Bytes = n
	r.MimeType = strings.SplitN(resp.Header.Get("Content-Type"), ";", 2)[0]
	if err != nil {
		r.Error = shortErr(err)
	}
	if r.Type == "img" && strings.Contains(r.MimeType, "font") {
		r.Type = "font"
	}
	return r
}

func shortErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i > 0 && len(s) > 80 {
		s = s[i+2:]
	}
	return s
}

func printStats(st *style, r statsReport) {
	row := func(k, v string) {
		fmt.Printf("  %s %s\n", st.c(cDim, fmt.Sprintf("%-15s", k)), v)
	}
	t := func(v float64) string {
		d := time.Duration(v * 1e6)
		return st.c(rttColorPage(d), fmt.Sprintf("%9s", fmtRTT(d)))
	}
	fmt.Printf("%s %s\n", st.c(cBold, "STATS"), st.c(cCyan+cBold, r.URL))
	if r.FinalURL != r.URL {
		row("final url", st.c(cCyan, r.FinalURL)+st.c(cDim, fmt.Sprintf("  (%d redirect(s))", r.Redirects)))
	}
	status := r.Status + " · " + r.Proto
	if r.TLS != "" {
		status += " · " + r.TLS
	}
	sc := cGreen
	if !strings.HasPrefix(r.Status, "2") {
		sc = cYellow
	}
	row("status", st.c(sc+cBold, status))
	if r.Server != "" {
		row("server", r.Server)
	}
	if r.RemoteAddr != "" {
		row("address", r.RemoteAddr)
	}
	if r.Title != "" {
		row("title", r.Title)
	}
	row("dns", t(r.DNSMs))
	row("connect", t(r.ConnectMs))
	if r.TLS != "" {
		row("tls handshake", t(r.TLSMs))
	}
	row("headers (ttfb)", t(r.HeaderMs)+st.c(cDim, "   header size ")+fmtSize(int64(r.HeaderBytes)))
	html := t(r.HTMLMs) + "   " + fmtSize(int64(r.HTMLBytes))
	if r.Encoding != "" {
		html += st.c(cDim, fmt.Sprintf(" (transfer %s %s)", fmtSize(r.HTMLTransfer), r.Encoding))
	}
	row("html", html)
	row("html <head>", fmt.Sprintf("%9s   %s", "", fmtSize(int64(r.HeadBytes))))
	row("html <body>", fmt.Sprintf("%9s   %s", "", fmtSize(int64(r.BodyBytes))))
	if r.InlineJS > 0 || r.InlineCSS > 0 {
		row("inline", fmt.Sprintf("%9s   script %s · style %s", "", fmtSize(int64(r.InlineJS)), fmtSize(int64(r.InlineCSS))))
	}
	if len(r.Summary) > 0 {
		fmt.Printf("  %s\n", st.c(cDim, fmt.Sprintf("resources (%d threads)", r.Threads)))
		fmt.Printf("    %s\n", st.c(cBold+cDim, fmt.Sprintf("%-6s %6s %12s %10s %7s", "TYPE", "COUNT", "SIZE", "SLOWEST", "FAILED")))
		for _, s := range r.Summary {
			failed := fmt.Sprintf("%7d", s.Failed)
			if s.Failed > 0 {
				failed = st.c(cRed, failed)
			} else {
				failed = st.c(cGray, failed)
			}
			d := time.Duration(s.SlowestMs * 1e6)
			fmt.Printf("    %s %6d %12s %s %s\n", st.c(cMagenta, fmt.Sprintf("%-6s", s.Type)), s.Count, fmtSize(s.Bytes),
				st.c(rttColorPage(d), fmt.Sprintf("%10s", fmtRTT(d))), failed)
		}
	}
	total := time.Duration(r.TotalMs * 1e6)
	row("total", fmt.Sprintf("%d requests · %s · page loaded in %s", r.Requests, st.c(cBold, fmtSize(r.TotalBytes)),
		st.c(rttColorPage(total)+cBold, fmtRTT(total))))
	res := append([]statsResource(nil), r.Resources...)
	sort.Slice(res, func(i, j int) bool { return res[i].TimeMs > res[j].TimeMs })
	if len(res) > 0 {
		fmt.Printf("  %s\n", st.c(cDim, "slowest"))
		for _, x := range res[:min(5, len(res))] {
			d := time.Duration(x.TimeMs * 1e6)
			extra := ""
			if x.Error != "" {
				extra = st.c(cRed, " "+x.Error)
			} else if x.Status >= 400 {
				extra = st.c(cRed, fmt.Sprintf(" HTTP %d", x.Status))
			}
			line := fmt.Sprintf("    %s %10s  %-5s %s%s", st.c(rttColorPage(d), fmt.Sprintf("%9s", fmtRTT(d))), fmtSize(x.Bytes),
				x.Type, x.URL, extra)
			fmt.Println(fitLine(line, st.width-1))
		}
	}
	for _, x := range r.Resources {
		if x.Error != "" || x.Status >= 400 {
			fmt.Printf("  %s %s %s\n", st.c(cRed, "failed"), x.URL, st.c(cDim, orDefault(x.Error, fmt.Sprintf("HTTP %d", x.Status))))
		}
	}
}

// rttColorPage colors web timings (more lenient than network RTTs).
func rttColorPage(d time.Duration) string {
	switch {
	case d < 200*time.Millisecond:
		return cGreen
	case d < time.Second:
		return cYellow
	}
	return cRed
}

// fmtSize formats a byte count as B, KB, MB, GB.
func fmtSize(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	return fmtBytes(float64(n))
}
