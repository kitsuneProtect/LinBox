// sandbox-tlsproxy is the per-box TLS/HTTP2/User-Agent interception helper.
// It is a single generic engine: browser/TLS profiles are passed as JSON data
// (resolved by the daemon from the shared profile catalog).
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

const helperVersion = "0.1.0"

type UpstreamProxy struct {
	Kind     string `json:"kind"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

type NetworkRule struct {
	Action   string `json:"action"`
	CIDR     string `json:"cidr,omitempty"`
	Port     string `json:"port,omitempty"`
	Protocol string `json:"protocol,omitempty"`
}

type HelperConfig struct {
	CAFile             string         `json:"caFile"`
	KeyFile            string         `json:"keyFile"`
	Profile            RuntimeProfile `json:"profile"`
	ProxyListen        string         `json:"proxyListen,omitempty"`
	TransparentListen  string         `json:"transparentListen,omitempty"`
	TransparentListen6 string         `json:"transparentListen6,omitempty"`
	AuthUser           string         `json:"authUser,omitempty"`
	AuthPass           string         `json:"authPass,omitempty"`
	UpstreamProxy      *UpstreamProxy `json:"upstreamProxy,omitempty"`
	DNSServer          string         `json:"dnsServer,omitempty"`
	Mark               int            `json:"mark,omitempty"`
	ReadyFile          string         `json:"readyFile,omitempty"`
	LogFile            string         `json:"logFile,omitempty"`
	ExtraRootCAFile    string         `json:"extraRootCaFile,omitempty"`
	Rules              []NetworkRule  `json:"rules,omitempty"`
	EnforceRules       bool           `json:"enforceRules,omitempty"`
	SpoofTCP           *SpoofTCPOpts  `json:"spoofTcp,omitempty"`
}

type SpoofTCPOpts struct {
	TTL    int `json:"ttl,omitempty"`
	MSS    int `json:"mss,omitempty"`
	RcvBuf int `json:"rcvbuf,omitempty"`
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.SetPrefix("sandbox-tlsproxy: ")
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "--version", "version":
		fmt.Println("sandbox-tlsproxy", helperVersion)
	case "--init-ca":
		if len(os.Args) != 3 {
			usage()
			os.Exit(2)
		}
		if err := initCAOnly(os.Args[2]); err != nil {
			log.Printf("init-ca: %v", err)
			os.Exit(1)
		}
	case "--prepare":
		if len(os.Args) != 4 {
			usage()
			os.Exit(2)
		}
		if err := prepare(os.Args[2], os.Args[3]); err != nil {
			log.Printf("prepare: %v", err)
			os.Exit(1)
		}
	case "--run":
		if len(os.Args) != 3 {
			usage()
			os.Exit(2)
		}
		if err := runHelper(os.Args[2]); err != nil {
			log.Printf("run: %v", err)
			os.Exit(1)
		}
	case "--selftest":
		if len(os.Args) != 3 {
			usage()
			os.Exit(2)
		}
		if err := runSelfTest(os.Args[2]); err != nil {
			fmt.Fprintf(os.Stderr, "selftest: %v\n", err)
			os.Exit(1)
		}
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, "usage: sandbox-tlsproxy --prepare <ca-dir> <profile.json> | --init-ca <ca-dir> | --run <config.json> | --version\n")
}

func runHelper(configPath string) error {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	var cfg HelperConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("parse config: %w", err)
	}
	if cfg.LogFile != "" {
		f, err := os.OpenFile(cfg.LogFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err == nil {
			defer f.Close()
			log.SetOutput(f)
		}
	}
	if cfg.ReadyFile != "" {
		_ = os.Remove(cfg.ReadyFile)
	}
	ca, err := loadCA(cfg.CAFile, cfg.KeyFile)
	if err != nil {
		return err
	}
	proxy, err := newProxy(&cfg, ca)
	if err != nil {
		return err
	}
	if err := proxy.start(); err != nil {
		return err
	}
	defer proxy.close()
	if cfg.ReadyFile != "" {
		if err := writeReadyFile(cfg.ReadyFile, cfg); err != nil {
			return err
		}
	}
	log.Printf("ready: profile=%s family=%s proxy=%q transparent=%q tls=%q", cfg.Profile.ID, cfg.Profile.Family, cfg.ProxyListen, cfg.TransparentListen, cfg.TransparentListen6)
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	<-sig
	log.Printf("shutting down")
	return nil
}

func writeReadyFile(file string, cfg HelperConfig) error {
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	payload := map[string]any{
		"pid":               os.Getpid(),
		"proxyListen":       cfg.ProxyListen,
		"transparentListen": cfg.TransparentListen,
		"profile":           cfg.Profile.ID,
		"ts":                time.Now().Unix(),
	}
	data, _ := json.Marshal(payload)
	tmp := fmt.Sprintf("%s.tmp-%d", file, os.Getpid())
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}

func initCAOnly(dir string) error {
	ca, err := ensureCA(dir, "")
	if err != nil {
		return err
	}
	_ = ca
	return nil
}

func isAddrInUse(err error) bool {
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		var sysErr *os.SyscallError
		if errors.As(opErr.Err, &sysErr) {
			return errors.Is(sysErr.Err, syscall.EADDRINUSE)
		}
	}
	return false
}
