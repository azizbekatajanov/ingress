//go:build !windows

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

// The root half of Fortinet IPsec (the unprivileged half is
// backend_ipsec.go). charon reads its strongswan.conf from STRONGSWAN_CONF
// and loads connections with swanctl; both files can run programs as root
// (strongswan.conf's start-scripts, swanctl.conf's updown), and both come
// from a user-writable place. So the wrapper, running as root:
//
//   - writes strongswan.conf itself, from fixed text, into a fresh 0700
//     directory under /var/run, never one the user can write to;
//   - copies swanctl.conf (written by Ingress from validated profile
//     fields) there after checking it has no updown or include, so it can't
//     be swapped between the check and charon reading it;
//   - points charon's start script at the swanctl next to the charon it
//     runs, after the same root-ownership check as charon itself.
//
// charon then loads the connection at startup; start_action=start makes it
// connect once (keyingtries=1: no retries with the user's credentials).

const (
	charonRunParent  = "/var/run"
	maxSwanctlConfSz = 64 << 10
)

// swanctl.conf keys that run a program or read another file, as a whole
// token anywhere: a key may follow "{" on the same line. A value that is
// exactly one of these words is refused too, which costs nothing.
var swanctlForbiddenKeyRe = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9_.@+-])(updown|include)([^A-Za-z0-9_.@+-]|$)`)

// prepareCharon sets up a charon run for wrapper options o, as root.
// Without --ipsec-conf it does nothing (another tool). It returns the
// environment to add for charon and a cleanup to call once charon exited.
func prepareCharon(tool string, o wrapperOpts) (env []string, cleanup func(), err error) {
	noop := func() {}
	if o.ipsecConf == "" {
		return nil, noop, nil
	}
	if filepath.Base(tool) != "charon" {
		return nil, noop, errors.New("--ipsec-conf is only for charon")
	}
	rounds, err := strconv.Atoi(o.xauthRounds)
	if err != nil || rounds < 1 || rounds > 3 {
		return nil, noop, fmt.Errorf("bad XAuth round count %q", o.xauthRounds)
	}
	swanctl, err := trustedExecPath(filepath.Join(filepath.Dir(tool), "swanctl"))
	if err != nil {
		return nil, noop, err
	}
	conf, err := readSwanctlConf(o.ipsecConf)
	if err != nil {
		return nil, noop, err
	}

	dir, err := os.MkdirTemp(charonRunParent, "ingress-charon-")
	if err != nil {
		return nil, noop, err
	}
	cleanup = func() { os.RemoveAll(dir) }
	if err := os.Chmod(dir, 0o700); err != nil {
		cleanup()
		return nil, noop, err
	}
	swanctlConf := filepath.Join(dir, "swanctl.conf")
	ssConf := filepath.Join(dir, "strongswan.conf")
	ss, err := renderStrongswanConf(swanctl, swanctlConf, rounds, o.fortinetVID)
	if err == nil {
		err = os.WriteFile(swanctlConf, conf, 0o600)
	}
	if err == nil {
		err = os.WriteFile(ssConf, []byte(ss), 0o600)
	}
	if err != nil {
		cleanup()
		return nil, noop, err
	}
	return []string{"STRONGSWAN_CONF=" + ssConf}, cleanup, nil
}

// readSwanctlConf reads the swanctl.conf Ingress wrote and checks it.
func readSwanctlConf(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New(T("comp.err.abs_path"))
	}
	// O_NOFOLLOW: a symlink planted at the path must not make root read
	// some other file.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSwanctlConfSz+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSwanctlConfSz {
		return nil, fmt.Errorf("%s is too large", path)
	}
	if err := checkSwanctlConf(string(data)); err != nil {
		return nil, err
	}
	return data, nil
}

// checkSwanctlConf refuses the swanctl.conf keys that run programs or pull
// in other files. Ingress never writes them; this is for a file swapped in
// or a profile field that slipped past validation.
func checkSwanctlConf(conf string) error {
	for i, line := range strings.Split(conf, "\n") {
		if swanctlForbiddenKeyRe.MatchString(line) {
			return fmt.Errorf("swanctl.conf line %d is not allowed: %s", i+1, strings.TrimSpace(line))
		}
	}
	return nil
}

// renderStrongswanConf is the whole strongswan.conf for an Ingress charon:
// log to stderr (which the pty wrapper forwards to Ingress) at level 1 —
// net too: its level-1 lines are the socket errors ("unable to bind
// socket", "error writing to socket"), packets are level 2 — load the
// connection at startup, answer at most rounds XAuth requests (the
// ingress-xauth plugin from ingress-deps).
func renderStrongswanConf(swanctl, swanctlConf string, rounds int, fortinetVID bool) (string, error) {
	for _, p := range []string{swanctl, swanctlConf} {
		if strings.ContainsAny(p, "'\"\\\n$`") {
			return "", fmt.Errorf("unsupported character in path %q", p)
		}
	}
	// fortinet_vid is read by our isakmp_vendor patch (charon.fortinet_vid);
	// on, the Aggressive Mode packet carries FortiClient's vendor ID set.
	vid := "no"
	if fortinetVID {
		vid = "yes"
	}
	// The start script goes through /bin/sh (popen): single-quote the paths.
	// 2>&1 so swanctl's errors are logged as "load: …" lines too.
	script := fmt.Sprintf("'%s' --load-all --noprompt --file '%s' 2>&1", swanctl, swanctlConf)
	return fmt.Sprintf(`# Written by Ingress for one connection; removed when charon exits.
charon {
	fortinet_vid = %s
	filelog {
		stderr {
			default = 1
			enc = 0
			asn = 0
			ike_name = no
			flush_line = yes
		}
	}
	start-scripts {
		load = "%s"
	}
	plugins {
		ingress-xauth {
			max_rounds = %d
		}
	}
}
`, vid, script, rounds), nil
}
