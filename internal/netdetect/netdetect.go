package netdetect

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Microck/colab-share/internal/state"
)

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// NATPosture classifies how regular inbound SSH reaches this host.
type NATPosture string

const (
	PostureDirectPublic NATPosture = "direct-public"
	PostureNAT          NATPosture = "nat"
	PostureCGNAT        NATPosture = "cgnat"
	PostureLANOnly      NATPosture = "lan-only"
	PostureOffline      NATPosture = "offline"
)

// TailscaleStatus summarizes the host's local Tailscale daemon state.
type TailscaleStatus struct {
	Installed    bool     `json:"installed"`
	BinaryPath   string   `json:"binary_path,omitempty"`
	Running      bool     `json:"running"`
	BackendState string   `json:"backend_state,omitempty"`
	IPv4         string   `json:"ipv4,omitempty"`
	AllIPs       []string `json:"all_ips,omitempty"`
	DNSName      string   `json:"dns_name,omitempty"`
	TailnetName  string   `json:"tailnet_name,omitempty"`
	Error        string   `json:"error,omitempty"`
}

// Report contains the complete host connectivity and transport probe result.
type Report struct {
	Tailscale            TailscaleStatus `json:"tailscale"`
	DirectPublicIPs      []string        `json:"direct_public_ips,omitempty"`
	LANIPs               []string        `json:"lan_ips,omitempty"`
	PublicIP             string          `json:"public_ip,omitempty"`
	Posture              NATPosture      `json:"posture"`
	RegularSSHLocalReady bool            `json:"regular_ssh_local_ready"`
	RegularSSHPublic     bool            `json:"regular_ssh_public"`
	RecommendedTransport state.Transport `json:"recommended_transport"`
	RecommendedBindIP    string          `json:"recommended_bind_ip"`
	Reason               string          `json:"reason"`
	Hint                 string          `json:"hint,omitempty"`
}

// Options allows tests and offline environments to customize external probes.
type Options struct {
	SkipPublicIPProbe bool
	PublicIPURLs      []string
	TailscaleBin      string
}

// Probe inspects Tailscale, local network interfaces, public IP, and NAT posture.
func Probe(ctx context.Context, opts Options) Report {
	var (
		ts       TailscaleStatus
		publicIP string
		wg       sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		ts = probeTailscale(ctx, opts.TailscaleBin)
	}()
	if !opts.SkipPublicIPProbe {
		urls := opts.PublicIPURLs
		if len(urls) == 0 {
			urls = []string{"https://api.ipify.org", "https://icanhazip.com"}
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			publicIP = probePublicIP(ctx, urls)
		}()
	}
	wg.Wait()

	directPub, lanIPs, hasCGNAT := inspectInterfaces(ts.IPv4)
	if publicIP == "" && len(directPub) > 0 {
		publicIP = directPub[0]
	}

	posture := classifyPosture(directPub, lanIPs, hasCGNAT, publicIP)
	rep := Report{
		Tailscale:            ts,
		DirectPublicIPs:      directPub,
		LANIPs:               lanIPs,
		PublicIP:             publicIP,
		Posture:              posture,
		RegularSSHLocalReady: len(directPub) > 0 || len(lanIPs) > 0,
		RegularSSHPublic:     posture == PostureDirectPublic,
	}
	applyRecommendation(&rep)
	return rep
}

// RecommendFromReport re-evaluates transport recommendation on a Report.
// Exported so tests can validate every matrix combination cleanly without mocks.
func RecommendFromReport(rep *Report) {
	applyRecommendation(rep)
}

func applyRecommendation(rep *Report) {
	tsUp := rep.Tailscale.Running && rep.Tailscale.IPv4 != ""

	switch {
	case tsUp && rep.Posture == PostureDirectPublic:
		rep.RecommendedTransport = state.TransportBoth
		rep.RecommendedBindIP = "0.0.0.0"
		rep.Reason = "Tailscale is running and this host has a direct public IP; exposing both gives tailnet peers private routing and other friends direct SSH."
		rep.Hint = "Use --transport tailscale to restrict access to your tailnet, or --transport tailscale-node for an isolated per-share Tailscale device."

	case tsUp:
		rep.RecommendedTransport = state.TransportTailscale
		rep.RecommendedBindIP = rep.Tailscale.IPv4
		rep.Reason = fmt.Sprintf("Tailscale is running (%s) and this host is behind %s; binding to the Tailscale interface avoids router port forwarding.", rep.Tailscale.IPv4, rep.Posture)
		rep.Hint = "For a friend outside your tailnet, run with --transport tailscale-node so you can share ONLY the sandbox device in Tailscale Admin."

	case rep.Posture == PostureDirectPublic:
		rep.RecommendedTransport = state.TransportSSH
		rep.RecommendedBindIP = "0.0.0.0"
		rep.Reason = fmt.Sprintf("Direct public IP detected (%s) without Tailscale; regular SSH works directly once the chosen port is open in your firewall.", rep.PublicIP)

	case rep.Posture == PostureNAT:
		rep.RecommendedTransport = state.TransportSSH
		rep.RecommendedBindIP = "0.0.0.0"
		rep.Reason = fmt.Sprintf("Host is behind NAT (LAN %s, public %s) and Tailscale is not running; regular SSH works on your LAN immediately.", firstOr(rep.LANIPs, "unknown"), rep.PublicIP)
		rep.Hint = "For a friend over the internet, either forward the SSH port on your router or run with --transport tailscale-node (no host Tailscale install required)."

	case rep.Posture == PostureCGNAT:
		rep.RecommendedTransport = state.TransportTailscaleNode
		rep.RecommendedBindIP = "127.0.0.1"
		rep.Reason = "Host appears to be behind carrier-grade NAT (CGNAT) without host Tailscale; an isolated Tailscale node (--transport tailscale-node) works without port forwarding."

	case rep.Posture == PostureLANOnly:
		rep.RecommendedTransport = state.TransportSSH
		rep.RecommendedBindIP = "0.0.0.0"
		rep.Reason = fmt.Sprintf("LAN interface detected (%s) with no public IP lookup; regular SSH works on the local network.", firstOr(rep.LANIPs, "unknown"))

	default:
		rep.RecommendedTransport = state.TransportSSH
		rep.RecommendedBindIP = "127.0.0.1"
		rep.Reason = "No external network interface or Tailscale detected; binding loopback only."
	}
}

// BuildEndpoints computes the ordered guest endpoints for a share given the
// selected transport, host port, and network report.
func BuildEndpoints(transport state.Transport, bindIP string, port int, rep Report) []state.Endpoint {
	var eps []state.Endpoint
	add := func(kind, host string, p int) {
		if host == "" || p <= 0 {
			return
		}
		for _, existing := range eps {
			if existing.Host == host && existing.Port == p {
				return
			}
		}
		eps = append(eps, state.Endpoint{Kind: kind, Host: host, Port: p})
	}

	if transport == state.TransportTailscale || transport == state.TransportBoth {
		if rep.Tailscale.DNSName != "" {
			add("tailscale", rep.Tailscale.DNSName, port)
		}
		if rep.Tailscale.IPv4 != "" {
			add("tailscale", rep.Tailscale.IPv4, port)
		}
	}

	if transport == state.TransportSSH || transport == state.TransportBoth {
		if bindIP != "" && bindIP != "0.0.0.0" && bindIP != "::" {
			kind := "ssh-lan"
			if addr, err := netip.ParseAddr(bindIP); err == nil && isPublicIPv4(addr) {
				kind = "ssh-public"
			}
			add(kind, bindIP, port)
		} else {
			if rep.PublicIP != "" && (rep.Posture == PostureDirectPublic || rep.Posture == PostureNAT) {
				add("ssh-public", rep.PublicIP, port)
			}
			for _, lan := range rep.LANIPs {
				add("ssh-lan", lan, port)
			}
			if len(eps) == 0 {
				add("ssh-lan", "127.0.0.1", port)
			}
		}
	}

	return eps
}

// PickFreePort returns the first bindable TCP port starting at startPort.
// Passing startPort=0 lets the OS assign an ephemeral port immediately.
func PickFreePort(bindIP string, startPort int) (int, error) {
	if bindIP == "" {
		bindIP = "0.0.0.0"
	}
	if startPort == 0 {
		ln, err := net.Listen("tcp", net.JoinHostPort(bindIP, "0"))
		if err != nil {
			return 0, fmt.Errorf("allocate ephemeral port on %s: %w", bindIP, err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		return port, nil
	}
	for port := startPort; port < startPort+100; port++ {
		ln, err := net.Listen("tcp", net.JoinHostPort(bindIP, fmt.Sprintf("%d", port)))
		if err == nil {
			_ = ln.Close()
			return port, nil
		}
	}
	return 0, fmt.Errorf("no free tcp port found on %s in range %d-%d", bindIP, startPort, startPort+99)
}

func probeTailscale(ctx context.Context, overrideBin string) TailscaleStatus {
	bin := overrideBin
	if bin == "" {
		if found, err := exec.LookPath("tailscale"); err == nil {
			bin = found
		} else if runtime.GOOS == "darwin" {
			macPath := "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
			if found, err := exec.LookPath(macPath); err == nil {
				bin = found
			}
		}
	}
	if bin == "" {
		return TailscaleStatus{Installed: false}
	}

	st := TailscaleStatus{Installed: true, BinaryPath: bin}
	tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	cmd := exec.CommandContext(tctx, bin, "status", "--json")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		st.Error = msg
		return st
	}

	var parsed struct {
		BackendState string `json:"BackendState"`
		Self         *struct {
			DNSName      string   `json:"DNSName"`
			TailscaleIPs []string `json:"TailscaleIPs"`
		} `json:"Self"`
		CurrentTailnet *struct {
			Name string `json:"Name"`
		} `json:"CurrentTailnet"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		st.Error = fmt.Sprintf("parse tailscale status: %v", err)
		return st
	}

	st.BackendState = parsed.BackendState
	st.Running = parsed.BackendState == "Running"
	if parsed.CurrentTailnet != nil {
		st.TailnetName = parsed.CurrentTailnet.Name
	}
	if parsed.Self != nil {
		st.DNSName = strings.TrimSuffix(parsed.Self.DNSName, ".")
		st.AllIPs = parsed.Self.TailscaleIPs
		for _, ipStr := range parsed.Self.TailscaleIPs {
			if addr, err := netip.ParseAddr(ipStr); err == nil && addr.Is4() {
				st.IPv4 = addr.String()
				break
			}
		}
	}
	return st
}

func inspectInterfaces(tailscaleIPv4 string) (directPublic []string, lan []string, hasCGNAT bool) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil, false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		// Skip container bridge/veth interfaces so LAN discovery points at the
		// real host NIC rather than docker0 or br-* internal subnets.
		if isContainerInterface(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP.To4())
			if !ok || !addr.Is4() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
				continue
			}
			ipStr := addr.String()
			if ipStr == tailscaleIPv4 {
				continue
			}
			switch {
			case cgnatPrefix.Contains(addr):
				hasCGNAT = true
			case addr.IsPrivate():
				lan = append(lan, ipStr)
			case isPublicIPv4(addr):
				directPublic = append(directPublic, ipStr)
			}
		}
	}
	return directPublic, lan, hasCGNAT
}

func isContainerInterface(name string) bool {
	prefixes := []string{"docker", "br-", "veth", "podman", "cni", "virbr", "tailscale", "utun"}
	lower := strings.ToLower(name)
	for _, p := range prefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}

func isPublicIPv4(addr netip.Addr) bool {
	if !addr.Is4() || addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	return !cgnatPrefix.Contains(addr)
}

func probePublicIP(ctx context.Context, urls []string) string {
	client := &http.Client{Timeout: 2 * time.Second}
	for _, u := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "colab-share")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 128))
		resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		candidate := strings.TrimSpace(string(body))
		if addr, err := netip.ParseAddr(candidate); err == nil && addr.Is4() && isPublicIPv4(addr) {
			return addr.String()
		}
	}
	return ""
}

func classifyPosture(directPublic, lan []string, hasCGNAT bool, publicIP string) NATPosture {
	if len(directPublic) > 0 {
		return PostureDirectPublic
	}
	if publicIP != "" {
		if hasCGNAT && len(lan) == 0 {
			return PostureCGNAT
		}
		if len(lan) > 0 {
			return PostureNAT
		}
		return PostureCGNAT
	}
	if hasCGNAT {
		return PostureCGNAT
	}
	if len(lan) > 0 {
		return PostureLANOnly
	}
	return PostureOffline
}

func firstOr(list []string, fallback string) string {
	if len(list) > 0 {
		return list[0]
	}
	return fallback
}
