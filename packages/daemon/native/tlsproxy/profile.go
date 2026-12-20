package main

import (
	"encoding/json"
	"fmt"
	"os"
)

type RuntimeTLSProfile struct {
	UtlsClientHello      string   `json:"utlsClientHello"`
	MinVersion           string   `json:"minVersion"`
	MaxVersion           string   `json:"maxVersion"`
	ALPN                 []string `json:"alpn"`
	CipherSuites         []uint16 `json:"cipherSuites"`
	Extensions           []uint16 `json:"extensions"`
	Grease               bool     `json:"grease"`
	ExtensionPermutation bool     `json:"extensionPermutation"`
	SupportedGroups      []uint16 `json:"supportedGroups"`
	KeyShares            []uint16 `json:"keyShares"`
	SignatureAlgorithms  []uint16 `json:"signatureAlgorithms"`
	CertCompression      []string `json:"certCompression"`
	SessionTickets       bool     `json:"sessionTickets"`
	TargetJA3            string   `json:"targetJa3,omitempty"`
	TargetJA4            string   `json:"targetJa4,omitempty"`
}

type RuntimeHTTP2Setting struct {
	ID    uint16 `json:"id"`
	Value uint32 `json:"value"`
}

type RuntimeHTTP2Priority struct {
	Stream     uint32 `json:"stream"`
	Dependency uint32 `json:"dependency"`
	Weight     uint8  `json:"weight"`
	Exclusive  bool   `json:"exclusive"`
}

type RuntimeHTTP2Profile struct {
	Settings          []RuntimeHTTP2Setting  `json:"settings"`
	WindowUpdate      uint32                 `json:"windowUpdate"`
	Priorities        []RuntimeHTTP2Priority `json:"priorities"`
	PseudoHeaderOrder []string               `json:"pseudoHeaderOrder"`
	HeaderOrder       []string               `json:"headerOrder"`
}

type RuntimeHeaders struct {
	UserAgent              string `json:"userAgent"`
	SecChUa                string `json:"secChUa,omitempty"`
	SecChUaMobile          string `json:"secChUaMobile,omitempty"`
	SecChUaPlatform        string `json:"secChUaPlatform,omitempty"`
	SecChUaPlatformVersion string `json:"secChUaPlatformVersion,omitempty"`
	SecChUaArch            string `json:"secChUaArch,omitempty"`
	SecChUaBitness         string `json:"secChUaBitness,omitempty"`
	SecChUaModel           string `json:"secChUaModel,omitempty"`
	SecChUaFullVersionList string `json:"secChUaFullVersionList,omitempty"`
	SecChUaFullVersion     string `json:"secChUaFullVersion,omitempty"`
	Accept                 string `json:"accept"`
	AcceptLanguage         string `json:"acceptLanguage"`
}

type RuntimeScreen struct {
	Width       int `json:"width"`
	Height      int `json:"height"`
	AvailWidth  int `json:"availWidth"`
	AvailHeight int `json:"availHeight"`
	ColorDepth  int `json:"colorDepth"`
	PixelDepth  int `json:"pixelDepth"`
}

type RuntimeBrand struct {
	Brand   string `json:"brand"`
	Version string `json:"version"`
}

type RuntimeUAData struct {
	Brands          []RuntimeBrand `json:"brands"`
	FullVersionList []RuntimeBrand `json:"fullVersionList"`
	Mobile          bool           `json:"mobile"`
	Platform        string         `json:"platform"`
	PlatformVersion string         `json:"platformVersion,omitempty"`
	Architecture    string         `json:"architecture,omitempty"`
	Bitness         string         `json:"bitness,omitempty"`
	Model           string         `json:"model,omitempty"`
}

type RuntimeJS struct {
	UserAgent           string         `json:"userAgent"`
	Platform            string         `json:"platform"`
	Vendor              string         `json:"vendor"`
	Oscpu               string         `json:"oscpu,omitempty"`
	HardwareConcurrency int            `json:"hardwareConcurrency"`
	DeviceMemory        *float64       `json:"deviceMemory,omitempty"`
	MaxTouchPoints      int            `json:"maxTouchPoints"`
	Language            string         `json:"language"`
	Languages           []string       `json:"languages"`
	WebGLVendor         string         `json:"webglVendor"`
	WebGLRenderer       string         `json:"webglRenderer"`
	Screen              RuntimeScreen  `json:"screen"`
	Timezone            string         `json:"timezone,omitempty"`
	Mobile              bool           `json:"mobile"`
	UserAgentData       *RuntimeUAData `json:"userAgentData,omitempty"`
}

type RuntimeProfile struct {
	ID        string              `json:"id"`
	Label     string              `json:"label"`
	Family    string              `json:"family"`
	Version   string              `json:"version"`
	Platform  string              `json:"platform"`
	OSPreset  string              `json:"osPreset,omitempty"`
	TLS       RuntimeTLSProfile   `json:"tls"`
	HTTP2     RuntimeHTTP2Profile `json:"http2"`
	Headers   RuntimeHeaders      `json:"headers"`
	JS        RuntimeJS           `json:"js"`
	Bypass    []string            `json:"bypass"`
	FailMode  string              `json:"failMode"`
	BlockQuic bool                `json:"blockQuic"`
	JSPatch   bool                `json:"jsPatch"`
}

func loadRuntimeProfile(file string) (RuntimeProfile, error) {
	var p RuntimeProfile
	raw, err := os.ReadFile(file)
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, fmt.Errorf("parse profile: %w", err)
	}
	if p.ID == "" {
		return p, fmt.Errorf("profile id is empty")
	}
	if p.Headers.UserAgent == "" {
		return p, fmt.Errorf("profile %s has empty User-Agent", p.ID)
	}
	if p.TLS.UtlsClientHello == "" {
		return p, fmt.Errorf("profile %s has no utls ClientHello preset", p.ID)
	}
	if p.FailMode != "fail-open" {
		p.FailMode = "fail-closed"
	}
	return p, nil
}

func (p *RuntimeProfile) isChromium() bool {
	return p.Family == "chromium"
}

func (p *RuntimeProfile) isFirefox() bool {
	return p.Family == "firefox"
}
