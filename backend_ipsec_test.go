package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func ipsecProfile() Profile {
	p := defaultProfile("i1", ProfileTypeFortinetIPsec)
	p.Host, p.Username = "195.0.2.18", "alice_tune"
	return p
}

func TestIPsecDefaultProfile(t *testing.T) {
	p := defaultProfile("x", ProfileTypeFortinetIPsec)
	if p.Port != "500" || p.FortinetIPsec == nil || p.Fortinet != nil || p.SSTP != nil {
		t.Fatalf("default IPsec profile: %+v", p)
	}
	// Switching the type keeps only the matching settings.
	p.Type = ProfileTypeSSTP
	normalizeProfile(&p)
	if p.FortinetIPsec != nil || p.SSTP == nil {
		t.Errorf("normalize to SSTP left IPsec settings: %+v", p)
	}
	if componentForProfileType(ProfileTypeFortinetIPsec) != "charon" {
		t.Error("IPsec profiles must run charon")
	}
	if _, ok := lookupComponent("charon"); !ok {
		t.Error("charon is not a known component")
	}
}

func TestIPsecPrepare(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Fortinet IPsec is macOS only")
	}
	p := ipsecProfile()
	p.FortinetIPsec.FortiToken = true
	b := &ipsecBackend{}
	l, err := b.Prepare(p, authInput{Password: "pw s3cret", PSK: `k"ey}#`}, "/x/charon")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Cleanup()

	if len(l.Args) != 0 || l.Stdin != "" {
		t.Errorf("charon takes no argv or stdin up front: %q %q", l.Args, l.Stdin)
	}
	if !reflect.DeepEqual(l.PromptReplies, map[string]string{"XAuth password:": "pw s3cret"}) {
		t.Errorf("prompt replies %q", l.PromptReplies)
	}
	if len(l.WrapperOpts) != 2 || !strings.HasPrefix(l.WrapperOpts[0], "--ipsec-conf=") || l.WrapperOpts[1] != "--ipsec-xauth-rounds=2" {
		t.Fatalf("wrapper opts %q", l.WrapperOpts)
	}
	path := strings.TrimPrefix(l.WrapperOpts[0], "--ipsec-conf=")
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("config file mode %v, want 0600", st.Mode().Perm())
	}
	data, _ := os.ReadFile(path)
	conf := string(data)
	if strings.Contains(conf, "pw s3cret") {
		t.Error("the XAuth password must not be written to the config")
	}
	if !strings.Contains(conf, "secret = 0x"+hex.EncodeToString([]byte(`k"ey}#`))) || strings.Contains(conf, `k"ey`) {
		t.Error("the PSK must be written hex-encoded only")
	}
	for _, want := range []string{
		"version = 1", "aggressive = yes", "remote_addrs = 195.0.2.18", "encap = yes",
		"keyingtries = 1", "rekey_time = 0s", "reauth_time = 0s", "over_time = 86400s", "vips = 0.0.0.0",
		"proposals = " + ipsecDefaultProposals, "id = alice_tune", "xauth_id = alice_tune",
		"remote_ts = 0.0.0.0/0", "esp_proposals = " + ipsecDefaultProposals, "start_action = start",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("config lacks %q:\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "remote_port") || strings.Contains(conf, "local_port") {
		t.Error("port 500 is the default and needs no remote_port or local_port")
	}
	if err := checkSwanctlConf(conf); err != nil {
		t.Errorf("the root wrapper would refuse our own config: %v", err)
	}

	l.Cleanup()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("Cleanup must remove the config (it holds the PSK)")
	}

	p.FortinetIPsec.FortiToken = false
	l2, err := b.Prepare(p, authInput{Password: "pw", PSK: "k"}, "/x/charon")
	if err != nil {
		t.Fatal(err)
	}
	l2.Cleanup()
	if l2.WrapperOpts[1] != "--ipsec-xauth-rounds=1" {
		t.Errorf("without FortiToken only the password round: %q", l2.WrapperOpts)
	}

	for _, auth := range []authInput{{PSK: "k"}, {Password: "pw"}} {
		if _, err := b.Prepare(p, auth, "/x/charon"); err == nil {
			t.Errorf("Prepare without password or PSK must fail: %+v", auth)
		}
	}
}

func TestIPsecSwanctlConfFields(t *testing.T) {
	p := ipsecProfile()
	p.Port = "4500"
	s := p.FortinetIPsec
	s.LocalID = "branch-office@example.com"
	s.IKEProposals = " AES256-SHA256-MODP2048 , aes128-sha1-modp1024 "
	s.ESPProposals = "aes256-sha256"
	s.Subnets = []string{"10.1.0.0/16", " ", "172.16.5.9/24"}
	conf, err := ipsecSwanctlConf(p, "k")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"remote_port = 4500", "local_port = 4500", "id = branch-office@example.com", "xauth_id = alice_tune",
		"proposals = aes256-sha256-modp2048,aes128-sha1-modp1024", "esp_proposals = aes256-sha256",
		"remote_ts = 10.1.0.0/16,172.16.5.0/24",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("config lacks %q:\n%s", want, conf)
		}
	}

	p.Host = "vpn.example.com"
	if _, err := ipsecSwanctlConf(p, "k"); err != nil {
		t.Errorf("host names are fine: %v", err)
	}
}

// Every profile value lands unquoted in swanctl.conf, which charon reads as
// root: nothing may end the value and start a key of its own.
func TestIPsecSwanctlConfRejectsInjection(t *testing.T) {
	cases := map[string]func(p *Profile){
		"username newline": func(p *Profile) { p.Username = "a\n            updown = /tmp/x" },
		"username brace":   func(p *Profile) { p.Username = "a}" },
		"username space":   func(p *Profile) { p.Username = "a b" },
		"local id equals":  func(p *Profile) { p.FortinetIPsec.LocalID = "a=b" },
		"local id hash":    func(p *Profile) { p.FortinetIPsec.LocalID = "a#b" },
		"host space":       func(p *Profile) { p.Host = "vpn.example.com updown" },
		"host brace":       func(p *Profile) { p.Host = "vpn}" },
		"port":             func(p *Profile) { p.Port = "500\nupdown=/x" },
		"ike proposals":    func(p *Profile) { p.FortinetIPsec.IKEProposals = "aes256}\nupdown = /x" },
		"esp proposals":    func(p *Profile) { p.FortinetIPsec.ESPProposals = "aes256=x" },
		"subnet":           func(p *Profile) { p.FortinetIPsec.Subnets = []string{"10.0.0.0/8\nupdown"} },
		"ipv6 subnet":      func(p *Profile) { p.FortinetIPsec.Subnets = []string{"fd00::/8"} },
	}
	for name, mutate := range cases {
		p := ipsecProfile()
		mutate(&p)
		if conf, err := ipsecSwanctlConf(p, "k"); err == nil {
			t.Errorf("%s: accepted:\n%s", name, conf)
		}
	}
}

func TestCheckSwanctlConf(t *testing.T) {
	for _, bad := range []string{
		"connections {\n  c {\n    children { c { updown = /tmp/evil } }\n  }\n}",
		"include /etc/passwd",
		"  UPDOWN=/x",
	} {
		if checkSwanctlConf(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := checkSwanctlConf("connections {\n  c {\n    id = updown_user\n  }\n}"); err != nil {
		t.Errorf("a value that merely contains the word is fine: %v", err)
	}
}

func TestRenderStrongswanConf(t *testing.T) {
	ss, err := renderStrongswanConf("/Library/Application Support/ingress/components/charon/bin/swanctl", "/var/run/ingress-charon-1/swanctl.conf", 2, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`load = "'/Library/Application Support/ingress/components/charon/bin/swanctl' --load-all --noprompt --file '/var/run/ingress-charon-1/swanctl.conf' 2>&1"`,
		"max_rounds = 2",
		"stderr {",
		"fortinet_vid = yes",
	} {
		if !strings.Contains(ss, want) {
			t.Errorf("strongswan.conf lacks %q:\n%s", want, ss)
		}
	}
	if strings.Contains(ss, "net = 0") {
		t.Error("net must stay at level 1: socket errors are logged there")
	}
	off, err := renderStrongswanConf("/c/swanctl", "/var/run/x/swanctl.conf", 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(off, "fortinet_vid = no") {
		t.Errorf("vendor ID mimic must default off:\n%s", off)
	}
	for _, bad := range []string{"/x/it's", `/x/a"b`, "/x/$(id)", "/x/`id`", "/x/a\nb"} {
		if _, err := renderStrongswanConf(bad, "/var/run/x/swanctl.conf", 1, false); err == nil {
			t.Errorf("path %q must be refused (it goes through /bin/sh)", bad)
		}
	}
}

func TestReadSwanctlConf(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.conf")
	os.WriteFile(good, []byte("connections {\n}\n"), 0o600)
	if _, err := readSwanctlConf(good); err != nil {
		t.Errorf("good file: %v", err)
	}
	link := filepath.Join(dir, "link.conf")
	os.Symlink(good, link)
	if _, err := readSwanctlConf(link); err == nil {
		t.Error("a symlink must be refused")
	}
	if _, err := readSwanctlConf("rel.conf"); err == nil {
		t.Error("a relative path must be refused")
	}
	bad := filepath.Join(dir, "bad.conf")
	os.WriteFile(bad, []byte("connections {\n  c { children { c { updown = /x } } }\n}\n"), 0o600)
	if _, err := readSwanctlConf(bad); err == nil {
		t.Error("updown must be refused")
	}
	big := filepath.Join(dir, "big.conf")
	os.WriteFile(big, []byte(strings.Repeat("#\n", maxSwanctlConfSz)), 0o600)
	if _, err := readSwanctlConf(big); err == nil {
		t.Error("an oversized file must be refused")
	}
}

func TestPrepareCharonOnlyForCharon(t *testing.T) {
	env, cleanup, err := prepareCharon("/x/openfortivpn", wrapperOpts{})
	cleanup()
	if err != nil || env != nil {
		t.Errorf("no --ipsec-conf: nothing to do, got %q %v", env, err)
	}
	if _, _, err := prepareCharon("/x/openfortivpn", wrapperOpts{ipsecConf: "/tmp/x.conf", xauthRounds: "1"}); err == nil {
		t.Error("--ipsec-conf with another tool must be refused")
	}
	for _, r := range []string{"", "0", "4", "x"} {
		if _, _, err := prepareCharon("/x/charon", wrapperOpts{ipsecConf: "/tmp/x.conf", xauthRounds: r}); err == nil {
			t.Errorf("round count %q must be refused", r)
		}
	}
}

func fatalEv(key string, args ...any) []lineEvent {
	return []lineEvent{{Kind: evFatal, Value: T(key, args...)}}
}

func TestIPsecParse(t *testing.T) {
	cases := map[string][]lineEvent{
		// Real charon 6.2 output (ingress-deps build, lab gateway).
		"02[IKE] XAuth authentication of 'labuser' (myself) failed":                              fatalEv("ipsec.err.xauth"),
		"05[IKE] ingress-xauth: gateway asked again (request 1, limit 0), not answering":         fatalEv("ipsec.err.more_rounds"),
		"12[IKE] ingress-xauth: no answer for XAuth request 1":                                   fatalEv("ipsec.err.no_answer"),
		"04[IKE] deleting IKE_SA lab[1] between 192.168.80.3[labuser]...192.168.80.2[lab-gw]":    fatalEv("ipsec.err.closed"),
		"10[IKE] XAuth authentication of 'labuser' (myself) successful":                          nil,
		"10[IKE] IKE_SA lab[1] established between 192.168.80.3[labuser]...192.168.80.2[lab-gw]": nil,
		"00[DMN] Starting IKE charon daemon (strongSwan 6.2.0, Linux 7.0.14-linuxkit, aarch64)":  nil,
		"00[CFG] WARNING: IKEv1 support is deprecated and will be removed soon":                  nil,
		"12[IKE] sending DPD request":                                                            nil,
		// Formats from the strongSwan 6.2 source.
		"09[NET] error writing to socket: No route to host":                  {{Kind: evError, Sticky: true, Value: T("ipsec.err.send", "error writing to socket: No route to host")}},
		"14[IKE] calculated HASH does not match HASH payload":                fatalEv("ipsec.err.psk"),
		"14[IKE] received AUTHENTICATION_FAILED error notify":                fatalEv("ipsec.err.psk"),
		"14[IKE] received NO_PROPOSAL_CHOSEN error notify":                   fatalEv("ipsec.err.proposals"),
		"14[IKE] received INVALID_ID_INFORMATION error notify":               fatalEv("ipsec.err.id"),
		"14[IKE] received PAYLOAD_MALFORMED error notify":                    fatalEv("ipsec.err.notify", "PAYLOAD_MALFORMED"),
		"14[IKE] no matching proposal found, sending NO_PROPOSAL_CHOSEN":     fatalEv("ipsec.err.proposals"),
		"09[IKE] establishing IKE_SA failed, peer not responding":            fatalEv("ipsec.err.no_response"),
		"09[IKE] giving up after 5 retransmits":                              fatalEv("ipsec.err.no_response"),
		"00[NET] unable to bind socket: Address already in use":              fatalEv("ipsec.err.ports"),
		"00[NET] could not open IPv4 NAT-T socket":                           fatalEv("ipsec.err.ports"),
		"00[DMN] charon already running ('/var/run/charon.pid' exists)":      fatalEv("ipsec.err.already_running"),
		"00[DMN] load: loading connection 'ingress' failed: invalid value":   fatalEv("ipsec.err.config", "invalid value"),
		"00[DMN] load: load-conn request failed: parsing 'proposals' failed": fatalEv("ipsec.err.config", "parsing 'proposals' failed"),
		"00[DMN] load: loaded connection 'ingress'":                          nil,
		"07[IKE] unable to resolve vpn.example.com, initiate aborted":        fatalEv("ipsec.err.resolve", "vpn.example.com"),
		"07[IKE] installing virtual IP 10.212.134.200 failed":                fatalEv("ipsec.err.vip"),
		"07[IKE] received DELETE for IKE_SA ingress[1]":                      fatalEv("ipsec.err.closed"),
		"07[IKE] destroying IKE_SA after failed XAuth authentication":        fatalEv("ipsec.err.closed"),
		"": nil,
		// A log line glued to the prompt before it (the answer isn't echoed).
		"XAuth password: 14[IKE] XAuth authentication of 'labuser' (myself) failed": fatalEv("ipsec.err.xauth"),
	}
	for line, want := range cases {
		if got := (&ipsecBackend{}).Parse(line, false); !reflect.DeepEqual(got, want) {
			t.Errorf("Parse(%q) =\n %+v\nwant\n %+v", line, got, want)
		}
	}
}

func TestIPsecParsePrompts(t *testing.T) {
	b := &ipsecBackend{}
	// A repeat of the password prompt (the auto-reply is used up).
	if got := b.Parse("XAuth password: ", true); !reflect.DeepEqual(got, fatalEv("ipsec.err.password_again")) {
		t.Errorf("password again: %+v", got)
	}
	otp := []lineEvent{{Kind: evPrompt, Prompt: PromptOTP}}
	for _, l := range []string{"XAuth code (round 2): ", "XAuth PIN (round 1): "} {
		if got := b.Parse(l, true); !reflect.DeepEqual(got, otp) {
			t.Errorf("%q: %+v", l, got)
		}
	}
	// The same text as a finished line isn't a prompt.
	if got := b.Parse("XAuth code (round 2):", false); got != nil {
		t.Errorf("terminated line taken as prompt: %+v", got)
	}
}

func TestIPsecParseTunnelUp(t *testing.T) {
	b := &ipsecBackend{}
	if got := b.Parse("11[IKE] installing new virtual IP 10.212.134.200", false); got != nil {
		t.Errorf("the virtual IP alone doesn't mean the tunnel is up: %+v", got)
	}
	got := b.Parse("12[IKE] CHILD_SA ingress{1} established with SPIs c111d3fa_i cfc90f30_o and TS 10.212.134.200/32 === 0.0.0.0/0", false)
	if want := []lineEvent{{Kind: evAssignedIP, Value: "10.212.134.200"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("child up: %+v", got)
	}

	// Real lab line, no mode config address: our side of the tunnel.
	got = (&ipsecBackend{}).Parse("12[IKE] CHILD_SA lab{1} established with SPIs c111d3fa_i cfc90f30_o and TS 192.168.80.3/32 === 10.99.0.0/24", false)
	if want := []lineEvent{{Kind: evAssignedIP, Value: "192.168.80.3"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("child up without vip: %+v", got)
	}
}

// Replays charon's whole output from a lab run: the ingress-deps charon 6.2
// (Linux build), started with the strongswan.conf and swanctl.conf this
// file's code renders, against a strongSwan gateway set up like a FortiGate
// dial-up (Aggressive Mode, PSK + XAuth, mode-config pool). Lines are fed
// the way Manager does: the unterminated prompt on its own, answered by
// PromptReplies, then the rest.
func replayCharon(t *testing.T, file string) (events []lineEvent) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", file))
	if err != nil {
		t.Fatal(err)
	}
	b := &ipsecBackend{}
	replies := map[string]string{ipsecPasswordPrompt: "x"}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, "XAuth password: "); ok {
			if _, ok := replies[ipsecPasswordPrompt]; !ok {
				t.Fatal("password prompted twice")
			}
			delete(replies, ipsecPasswordPrompt)
			line = rest
		}
		events = append(events, b.Parse(line, false)...)
	}
	if len(replies) != 0 {
		t.Error("the password was never asked for")
	}
	return events
}

func TestIPsecParseLabRun(t *testing.T) {
	// Up, then the user disconnects (SIGTERM): the "deleting IKE_SA" fatal
	// comes while Manager is already cancelling, so it's ignored there.
	got := replayCharon(t, "charon-lab-ok.log")
	want := []lineEvent{{Kind: evAssignedIP, Value: "10.99.1.1"}, fatalEv("ipsec.err.closed")[0]}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ok run:\n %+v\nwant\n %+v", got, want)
	}

	// Wrong password: the first event stops charon (it would keep running).
	got = replayCharon(t, "charon-lab-wrong-password.log")
	if want := fatalEv("ipsec.err.xauth"); !reflect.DeepEqual(got, want) {
		t.Errorf("wrong password run:\n %+v\nwant\n %+v", got, want)
	}
}

func TestIPsecProfileTransfer(t *testing.T) {
	p := ipsecProfile()
	p.Name = "Bank IPsec"
	p.FortinetIPsec.LocalID = "branch"
	p.FortinetIPsec.FortiToken = true
	p.FortinetIPsec.Subnets = []string{"10.0.0.0/8"}
	data, err := exportProfiles([]Profile{p}, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseProfiles(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Type != ProfileTypeFortinetIPsec || !reflect.DeepEqual(got[0].FortinetIPsec, p.FortinetIPsec) {
		t.Errorf("round trip lost IPsec settings: %+v", got)
	}
}
