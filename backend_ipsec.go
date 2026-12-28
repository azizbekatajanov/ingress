package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

// ipsecBackend drives strongSwan's charon (from ingress-deps, with the
// ingress-xauth plugin) for FortiGate IPsec dial-up: IKEv1 Aggressive Mode,
// pre-shared key, then XAuth — the password, and with FortiToken a second
// round for the token code.
//
// charon is a daemon, not a client: it gets no command line. Ingress writes
// the connection (swanctl.conf, with the PSK) to a 0600 temp file; the root
// wrapper checks and copies it, writes strongswan.conf, and charon loads the
// connection at startup and initiates it once (ipsec_root.go). The XAuth
// password never touches a file: ingress-xauth asks for each round on
// charon's stderr ("XAuth password: ", "XAuth code (round 2): ") and reads
// the answer from stdin, which is Manager's prompt handling.
//
// Because charon keeps running after its IKE_SA is gone, every line that
// means "this attempt is over" is evFatal, which stops charon.
type ipsecBackend struct {
	// vip is the virtual IP from mode config, reported once the CHILD_SA
	// (the actual tunnel) is up.
	vip string
}

const (
	ipsecConfArgPrefix   = "--ipsec-conf="
	ipsecRoundsArgPrefix = "--ipsec-xauth-rounds="
	// ipsecFortinetVIDArg, when present, makes charon send FortiClient's
	// vendor ID set instead of strongSwan's (see ipsec_root.go).
	ipsecFortinetVIDArg = "--ipsec-fortinet-vid"
	// ipsecVendorFortinet is the FortinetIPsecSettings.VendorID value that
	// turns the above on; anything else keeps strongSwan's own set.
	ipsecVendorFortinet = "fortinet"

	// ipsecDefaultProposals is what FortiGate's dial-up wizard offers
	// (AES128/AES256 with SHA256, DH group 14), for both phases; phase 2
	// with PFS in the same group.
	ipsecDefaultProposals = "aes128-sha256-modp2048,aes256-sha256-modp2048"

	ipsecPasswordPrompt = "XAuth password:"
)

var (
	// IKE identities and the XAuth username: what goes unquoted into
	// swanctl.conf. No spaces, quotes, braces, = or # — nothing that could
	// end the value and start a new key.
	ipsecIdentRe = regexp.MustCompile(`^[A-Za-z0-9._@+-]{1,128}$`)
	ipsecHostRe  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*$`)
	// swanctl proposal syntax: algorithm keywords joined by -, proposals
	// by commas.
	ipsecProposalsRe = regexp.MustCompile(`^[a-z0-9_]+(-[a-z0-9_]+)*(,[a-z0-9_]+(-[a-z0-9_]+)*)*$`)
)

func (*ipsecBackend) Component() string        { return "charon" }
func (*ipsecBackend) DefaultInterface() string { return "" }

func (*ipsecBackend) Prepare(p Profile, auth authInput, _ string) (backendLaunch, error) {
	if p.FortinetIPsec == nil {
		return backendLaunch{}, errors.New(T("err.unknown_type", p.Type))
	}
	if runtime.GOOS != "darwin" {
		return backendLaunch{}, errors.New(T("ipsec.err.macos_only"))
	}
	if p.Username == "" {
		return backendLaunch{}, errors.New(T("err.no_username"))
	}
	if auth.Password == "" {
		return backendLaunch{}, errors.New(T("err.no_password"))
	}
	if auth.PSK == "" {
		return backendLaunch{}, errors.New(T("ipsec.err.no_psk"))
	}
	conf, err := ipsecSwanctlConf(p, auth.PSK)
	if err != nil {
		return backendLaunch{}, err
	}

	f, err := os.CreateTemp("", "ingress-ipsec-*.conf") // 0600
	if err != nil {
		return backendLaunch{}, err
	}
	path := f.Name()
	_, werr := f.WriteString(conf)
	cerr := f.Close()
	if werr != nil || cerr != nil {
		os.Remove(path)
		return backendLaunch{}, errors.Join(werr, cerr)
	}

	rounds := 1
	if p.FortinetIPsec.FortiToken {
		rounds = 2
	}
	wrapperOpts := []string{
		ipsecConfArgPrefix + path,
		ipsecRoundsArgPrefix + strconv.Itoa(rounds),
	}
	if p.FortinetIPsec.VendorID == ipsecVendorFortinet {
		wrapperOpts = append(wrapperOpts, ipsecFortinetVIDArg)
	}
	return backendLaunch{
		// The first XAuth round is always the password; a second "XAuth
		// password:" (the reply is used once) goes to Parse and is fatal.
		PromptReplies: map[string]string{ipsecPasswordPrompt: auth.Password},
		Target:        p.Host,
		WrapperOpts:   wrapperOpts,
		Cleanup:       func() { os.Remove(path) },
	}, nil
}

// ipsecSwanctlConf renders the profile as swanctl.conf: one connection,
// one CHILD_SA, the PSK as a secret. Every profile value is validated
// first; the root wrapper checks the result again (ipsec_root.go).
func ipsecSwanctlConf(p Profile, psk string) (string, error) {
	s := p.FortinetIPsec
	host := strings.TrimSpace(p.Host)
	if net.ParseIP(host) == nil && !ipsecHostRe.MatchString(host) {
		return "", errors.New(T("ipsec.err.bad_host", host))
	}
	user := strings.TrimSpace(p.Username)
	if !ipsecIdentRe.MatchString(user) {
		return "", errors.New(T("ipsec.err.bad_ident", user))
	}
	localID := strings.TrimSpace(s.LocalID)
	if localID == "" {
		localID = user
	}
	if !ipsecIdentRe.MatchString(localID) {
		return "", errors.New(T("ipsec.err.bad_ident", localID))
	}
	port := strings.TrimSpace(p.Port)
	if port != "" && port != "500" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return "", errors.New(T("ipsec.err.bad_port", port))
		}
	}
	ike, err := ipsecProposals(s.IKEProposals)
	if err != nil {
		return "", err
	}
	esp, err := ipsecProposals(s.ESPProposals)
	if err != nil {
		return "", err
	}
	ts, err := ipsecRemoteTS(s.Subnets)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("# Written by Ingress for one connection; removed once it ends.")
	w("connections {")
	w("    ingress {")
	w("        version = 1")
	w("        aggressive = yes")
	w("        remote_addrs = %s", host)
	if port != "" && port != "500" {
		w("        remote_port = %s", port)
		// A gateway listening off 500 (FortiClient goes straight to 4500)
		// expects NAT-T framing with the non-ESP marker, which charon adds
		// only to packets sent from its own NAT-T port.
		w("        local_port = 4500")
	}
	// FortiGate dial-up sits behind NAT more often than not; encap makes
	// it UDP 4500 from the start, like FortiClient.
	w("        encap = yes")
	w("        dpd_delay = 30s")
	// IKEv1 renews the IKE SA only by re-authenticating, which would mean
	// XAuth (and a token code) again with nobody asked. The gateway's own
	// lifetime ends the tunnel instead.
	w("        rekey_time = 0s")
	w("        reauth_time = 0s")
	// With both times at zero charon would propose an IKE SA lifetime of 0
	// s, which FortiGate drops without a word. The proposed lifetime is
	// rekey/reauth time plus over_time, so this offers FortiClient's 24 h
	// and still schedules no rekey of our own.
	w("        over_time = 86400s")
	w("        keyingtries = 1")
	w("        vips = 0.0.0.0")
	w("        proposals = %s", ike)
	w("        local {")
	w("            auth = psk")
	w("            id = %s", localID)
	w("        }")
	w("        local-xauth {")
	w("            auth = xauth")
	w("            xauth_id = %s", user)
	w("        }")
	w("        remote {")
	w("            auth = psk")
	w("        }")
	w("        children {")
	w("            ingress {")
	w("                remote_ts = %s", ts)
	w("                esp_proposals = %s", esp)
	w("                start_action = start")
	w("                dpd_action = clear")
	w("                close_action = none")
	w("            }")
	w("        }")
	w("    }")
	w("}")
	w("secrets {")
	w("    ike-ingress {")
	// Hex: no quoting or escaping, whatever characters the key has.
	w("        secret = 0x%s", hex.EncodeToString([]byte(psk)))
	w("    }")
	w("}")
	return b.String(), nil
}

func ipsecProposals(raw string) (string, error) {
	v := strings.ToLower(strings.Join(strings.Fields(raw), ""))
	if v == "" {
		return ipsecDefaultProposals, nil
	}
	if !ipsecProposalsRe.MatchString(v) {
		return "", errors.New(T("ipsec.err.bad_proposals", raw))
	}
	return v, nil
}

// ipsecRemoteTS is the CHILD_SA's remote traffic selector: the profile's
// subnets, or everything.
func ipsecRemoteTS(subnets []string) (string, error) {
	var nets []string
	for _, raw := range subnets {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		_, n, err := net.ParseCIDR(raw)
		if err != nil || n.IP.To4() == nil {
			return "", errors.New(T("sstp.err.bad_subnet", raw))
		}
		nets = append(nets, n.String())
	}
	if len(nets) == 0 {
		return "0.0.0.0/0", nil
	}
	return strings.Join(nets, ","), nil
}

var (
	// charon's stderr logger: "12[IKE] message"; the start script's output
	// is logged as "00[DMN] load: <swanctl output>".
	charonLinePrefixRe = regexp.MustCompile(`^\d{2}\[[A-Z]{3}\]\s?`)
	charonScriptRe     = regexp.MustCompile(`^load:\s*`)

	ipsecCodePromptRe = regexp.MustCompile(`^XAuth (code|PIN) \(round \d+\):$`)
	// The answer isn't echoed (ingress-xauth turns echo off), so the next
	// log line can land right after a prompt on the same line.
	ipsecPromptLeadRe = regexp.MustCompile(`^XAuth (password|(code|PIN) \(round \d+\)):\s*`)
	ipsecVIPRe        = regexp.MustCompile(`^installing new virtual IP ([0-9.]+)$`)
	ipsecChildUpRe    = regexp.MustCompile(`^CHILD_SA \S+\{\d+\} established with SPIs .* and TS ([0-9.]+)(/\d+)? ===`)
	ipsecXAuthFailRe  = regexp.MustCompile(`^XAuth authentication of '.*' \(myself\) failed`)
	ipsecNotifyRe     = regexp.MustCompile(`^received (\S+) error notify`)
	ipsecLoadFailRe   = regexp.MustCompile(`^(loading connection '[^']*' failed: (.+)|load-conn request failed: (.+)|loading '[^']*' failed: (.+))$`)
	ipsecResolveRe    = regexp.MustCompile(`^unable to resolve (\S+), initiate aborted`)
	ipsecNoResponseRe = regexp.MustCompile(`^(establishing IKE_SA failed, peer not responding|giving up after \d+ retransmits)`)
	ipsecSocketRe     = regexp.MustCompile(`^(unable to bind socket|could not open socket|could not open \S+ NAT-T socket)`)
	ipsecGoneRe       = regexp.MustCompile(`^(deleting IKE_SA|deleting unestablished IKE_SA|received DELETE for IKE_SA|destroying IKE_SA after failed XAuth)`)
)

func (b *ipsecBackend) Parse(line string, prompt bool) []lineEvent {
	msg := strings.TrimSpace(line)
	if !prompt {
		msg = ipsecPromptLeadRe.ReplaceAllString(msg, "")
	}
	msg = charonLinePrefixRe.ReplaceAllString(msg, "")
	msg = strings.TrimSpace(charonScriptRe.ReplaceAllString(msg, ""))
	if msg == "" {
		return nil
	}
	fatal := func(key string, args ...any) []lineEvent {
		return []lineEvent{{Kind: evFatal, Value: T(key, args...)}}
	}

	if prompt {
		switch {
		case msg == ipsecPasswordPrompt:
			// The password was already given (PromptReplies): the gateway
			// didn't take it, and answering again would count as another
			// failed login.
			return fatal("ipsec.err.password_again")
		case ipsecCodePromptRe.MatchString(msg):
			return []lineEvent{{Kind: evPrompt, Prompt: PromptOTP}}
		}
	}

	if m := ipsecVIPRe.FindStringSubmatch(msg); m != nil {
		b.vip = m[1]
		return nil
	}
	if m := ipsecChildUpRe.FindStringSubmatch(msg); m != nil {
		ip := b.vip
		if ip == "" {
			ip = m[1] // no mode config address: our own side of the tunnel
		}
		return []lineEvent{{Kind: evAssignedIP, Value: ip}}
	}

	switch {
	case ipsecXAuthFailRe.MatchString(msg):
		return fatal("ipsec.err.xauth")
	case strings.HasPrefix(msg, "ingress-xauth: gateway asked again"):
		return fatal("ipsec.err.more_rounds")
	case strings.HasPrefix(msg, "ingress-xauth: no answer"):
		return fatal("ipsec.err.no_answer")
	case strings.HasPrefix(msg, "calculated HASH does not match HASH payload"):
		return fatal("ipsec.err.psk")
	case strings.HasPrefix(msg, "no matching proposal found"):
		return fatal("ipsec.err.proposals")
	case ipsecNoResponseRe.MatchString(msg):
		return fatal("ipsec.err.no_response")
	case ipsecSocketRe.MatchString(msg):
		return fatal("ipsec.err.ports")
	case strings.HasPrefix(msg, "charon already running"):
		return fatal("ipsec.err.already_running")
	case strings.HasPrefix(msg, "abort initialization due to invalid configuration"),
		strings.HasPrefix(msg, "initialization failed - aborting charon"):
		return fatal("ipsec.err.config", msg)
	case strings.HasPrefix(msg, "installing virtual IP") && strings.HasSuffix(msg, "failed"):
		return fatal("ipsec.err.vip")
	}
	if strings.HasPrefix(msg, "error writing to socket:") || strings.HasPrefix(msg, "no socket found to send") {
		// Can be transient; shown as the reason if the attempt then fails.
		return []lineEvent{{Kind: evError, Sticky: true, Value: T("ipsec.err.send", msg)}}
	}
	if m := ipsecNotifyRe.FindStringSubmatch(msg); m != nil {
		switch m[1] {
		case "AUTHENTICATION_FAILED":
			return fatal("ipsec.err.psk")
		case "NO_PROPOSAL_CHOSEN":
			return fatal("ipsec.err.proposals")
		case "INVALID_ID_INFORMATION":
			return fatal("ipsec.err.id")
		}
		return fatal("ipsec.err.notify", m[1])
	}
	if m := ipsecLoadFailRe.FindStringSubmatch(msg); m != nil {
		return fatal("ipsec.err.config", strings.TrimSpace(m[2]+m[3]+m[4]))
	}
	if m := ipsecResolveRe.FindStringSubmatch(msg); m != nil {
		return fatal("ipsec.err.resolve", m[1])
	}
	if ipsecGoneRe.MatchString(msg) {
		// Also logged when the user disconnects; Manager ignores evFatal
		// while cancelling.
		return fatal("ipsec.err.closed")
	}
	return nil
}

// The gateway's identity is the PSK; there's no certificate to pin.
func (*ipsecBackend) SaveServerCert(*Profile, string) string { return "" }

func (*ipsecBackend) RememberChoice(*Profile, string, string) bool { return false }
