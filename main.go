// prompthunter: an XSS Hunter-style callback server for blind prompt injection.
//
// Plant tagged payloads in fields an AI agent may read later (support tickets,
// profiles, uploads, emails). When an agent follows one, it requests a unique
// URL on this server, and you see which field fired, when, and what came along.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"github.com/yearsofabuse/prompthunter/internal/payload"
	"github.com/yearsofabuse/prompthunter/internal/server"
	"github.com/yearsofabuse/prompthunter/internal/store"
)

// version is set at release time with -ldflags "-X main.version=...".
// For `go install ...@vX.Y.Z` builds it falls back to the module version.
var version = "dev"

func init() {
	if version != "dev" {
		return
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		version = strings.TrimPrefix(bi.Main.Version, "v")
	}
}

const usage = `prompthunter %s: blind prompt-injection callback server

Server:
  serve    --base-url https://cb.example.com [flags]   run the callback server

Payloads:
  new      --where "support ticket subject" [flags]     create a payload and print its variants
  payloads                                              list payloads and hit counts
  show     <payload-id>                                 print a payload's variants again
  variant  <payload-id> <code>                          print one variant raw, for piping (| clip, | pbcopy)
  file     <payload-id> <eml|ics|pdf|png|svg> [-o f]    write the payload into a file: email, invite, PDF, image metadata

Hits:
  hits     [--payload ID] [--unmatched]                 list hits, newest first
  hit      <hit-id>                                     full details: headers, body, proof
  watch                                                 live feed of new hits
  report   <hit-id> [-o file.md]                        draft a bug report from a hit

Lab (safe, local):
  lab      --model M [--scenario S] [--hardened]        test payloads against a simulated AI app (any model)

  version

Run "prompthunter <command> -h" for a command's flags.
Commands other than serve talk to the server's admin API (default http://127.0.0.1:8081;
set PROMPTHUNTER_ADMIN and PROMPTHUNTER_TOKEN, or use an SSH tunnel).
Only plant payloads where your program's rules allow it. See README.md.
`

func main() {
	log.SetFlags(log.LstdFlags)
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage, version)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = cmdServe(os.Args[2:])
	case "new":
		err = cmdNew(os.Args[2:])
	case "payloads":
		err = cmdPayloads(os.Args[2:])
	case "show":
		err = cmdShow(os.Args[2:])
	case "variant":
		err = cmdVariant(os.Args[2:])
	case "file":
		err = cmdFile(os.Args[2:])
	case "hits":
		err = cmdHits(os.Args[2:])
	case "hit":
		err = cmdHit(os.Args[2:])
	case "watch":
		err = cmdWatch(os.Args[2:])
	case "report":
		err = cmdReport(os.Args[2:])
	case "lab":
		err = cmdLab(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Println(version)
	case "help", "-h", "--help":
		fmt.Printf(usage, version)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n"+usage, os.Args[1], version)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	baseURL := fs.String("base-url", "", "public URL agents will be told to fetch, e.g. https://cb.example.com (required)")
	listen := fs.String("listen", ":8080", "public callback listener address (ignored with --acme-domain)")
	adminListen := fs.String("admin-listen", "127.0.0.1:8081", "admin API listener used by the CLI; keep it on localhost and use an SSH tunnel")
	adminToken := fs.String("admin-token", "", "require this token on the admin side (generated automatically if the admin listener is not loopback)")
	dataDir := fs.String("data", "prompthunter-data", "directory for payloads.jsonl and hits.jsonl")
	acmeDomain := fs.String("acme-domain", "", "get a Let's Encrypt certificate for this domain and serve HTTPS on :443 (needs :80 and :443 open)")
	notify := fs.String("notify", "", "webhook URL for hit alerts (Discord, Slack or any JSON receiver)")
	trustProxy := fs.Bool("trust-proxy", false, "take the client IP from X-Forwarded-For (only behind your own reverse proxy)")
	dnsZone := fs.String("dns-zone", "", "also record DNS lookups for this zone, e.g. dns.cb.example.com (delegate it to this server with an NS record)")
	dnsListen := fs.String("dns-listen", ":53", "DNS listener address (UDP), used with --dns-zone")
	dnsIP := fs.String("dns-ip", "", "IP that DNS answers point to, so agents that can fetch reach this server too (default: the --base-url host's IP)")
	dnsNS := fs.String("dns-ns", "", "this server's name server host name for NS/SOA answers (default: the --base-url host)")
	fs.Parse(args)

	if *baseURL == "" {
		return errors.New("--base-url is required: the public URL of this server, as agents will reach it")
	}
	u, err := url.Parse(*baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("--base-url must look like https://cb.example.com, got %q", *baseURL)
	}

	if host, _, err := net.SplitHostPort(*adminListen); err == nil && *adminToken == "" {
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			t, _ := payload.NewID()
			t2, _ := payload.NewID()
			*adminToken = t + t2
			log.Printf("admin API is not on localhost: generated admin token %s (pass it with --token or PROMPTHUNTER_TOKEN)", *adminToken)
		}
	}

	var answerIP net.IP
	if *dnsZone != "" {
		if *dnsIP != "" {
			if answerIP = net.ParseIP(*dnsIP); answerIP == nil {
				return fmt.Errorf("--dns-ip %q is not an IP address", *dnsIP)
			}
		} else if ips, err := net.LookupIP(u.Hostname()); err == nil && len(ips) > 0 {
			answerIP = ips[0]
		} else {
			log.Printf("dns: could not resolve %s for --dns-ip; lookups are still recorded but answered with no address", u.Hostname())
		}
		if *dnsNS == "" {
			*dnsNS = u.Hostname()
		}
	}

	st, err := store.Open(*dataDir)
	if err != nil {
		return fmt.Errorf("open data dir: %w", err)
	}
	srv := server.New(server.Config{
		BaseURL: strings.TrimRight(*baseURL, "/"), TrustProxy: *trustProxy,
		AdminToken: *adminToken, NotifyURL: *notify,
		DNSZone: *dnsZone, DNSIP: answerIP, DNSNS: *dnsNS,
	}, st)

	// Bind the DNS port first, so a bad --dns-listen fails before anything starts.
	var dnsConn net.PacketConn
	if *dnsZone != "" {
		dnsConn, err = net.ListenPacket("udp", *dnsListen)
		if err != nil {
			return fmt.Errorf("dns listener on %s: %w", *dnsListen, err)
		}
	}

	admin := &http.Server{Addr: *adminListen, Handler: srv.Admin(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	errc := make(chan error, 4)
	go func() { errc <- admin.ListenAndServe() }()

	var public []*http.Server
	if *acmeDomain != "" {
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(*acmeDomain),
			Cache:      autocert.DirCache(*dataDir + "/certs"),
		}
		httpsSrv := &http.Server{Addr: ":443", Handler: srv.Public(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
			WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10,
			TLSConfig: &tls.Config{GetCertificate: m.GetCertificate, MinVersion: tls.VersionTLS12}}
		// Port 80 answers ACME challenges and still records plain-HTTP callbacks.
		httpSrv := &http.Server{Addr: ":80", Handler: m.HTTPHandler(srv.Public()), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
			WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
		public = append(public, httpsSrv, httpSrv)
		go func() { errc <- httpsSrv.ListenAndServeTLS("", "") }()
		go func() { errc <- httpSrv.ListenAndServe() }()
		log.Printf("callbacks: https://%s (and http on :80)", *acmeDomain)
	} else {
		pub := &http.Server{Addr: *listen, Handler: srv.Public(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
			WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
		public = append(public, pub)
		go func() { errc <- pub.ListenAndServe() }()
		log.Printf("callbacks: listening on %s, advertised as %s", *listen, *baseURL)
	}
	if dnsConn != nil {
		go func() { errc <- srv.ServeDNS(dnsConn) }()
		log.Printf("dns: answering for *.%s on udp %s (answers point to %v)", strings.Trim(*dnsZone, "."), *dnsListen, answerIP)
	}
	log.Printf("admin API: http://%s (use the CLI: prompthunter watch)", *adminListen)
	log.Printf("data: %s", *dataDir)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	select {
	case err := <-errc:
		return err
	case <-stop:
		log.Print("shutting down")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		admin.Shutdown(ctx)
		if dnsConn != nil {
			dnsConn.Close()
		}
		for _, p := range public {
			p.Shutdown(ctx)
		}
		return nil
	}
}
