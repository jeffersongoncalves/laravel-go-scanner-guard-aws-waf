// Package scannerguardawswaf is the AWS WAF denylist sink for laravel-go-scanner-guard: it
// replaces WAF IP sets (one IPv4, one IPv6) with the bans and IPBlocklist; a web ACL rule
// referencing them blocks those IPs at CloudFront, an Application Load Balancer or API Gateway.
package scannerguardawswaf

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/wafv2"
	"github.com/aws/aws-sdk-go-v2/service/wafv2/types"
	laravel "go.laravel.com"

	sg "github.com/jeffersongoncalves/laravel-go-scanner-guard"
)

// HashKey is the cache key prefix of the SHA-256 of the last list written to each set (the ARN
// follows).
const HashKey = "scanner-guard-aws-waf:synced-hash:"

// MaxAddresses is the AWS quota of an IP set, not adjustable.
const MaxAddresses = 10_000

// Config holds the SCANNER_GUARD_AWS_WAF_* settings.
type Config struct {
	IPv4ARN string // SCANNER_GUARD_AWS_WAF_IPV4_ARN. "" = IPv4 stays out of AWS
	IPv6ARN string // SCANNER_GUARD_AWS_WAF_IPV6_ARN. "" = IPv6 stays out of AWS
}

// IPSetARN is an IP set ARN's parts.
type IPSetARN struct {
	Region string
	Scope  types.Scope // CLOUDFRONT for global, REGIONAL otherwise
	Name   string
	ID     string
}

func word(s string) bool {
	return s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") == ""
}

// ParseARN reads arn:aws:wafv2:<region>:<account>:<regional|global>/ipset/<name>/<id>.
func ParseARN(arn string) (IPSetARN, bool) {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 || parts[2] != "wafv2" {
		return IPSetARN{}, false
	}
	region, account, resource := parts[3], parts[4], strings.Split(parts[5], "/")
	if len(resource) != 4 || resource[1] != "ipset" || strings.Trim(account, "0123456789") != "" ||
		!word(region) || !word(resource[2]) || !word(resource[3]) {
		return IPSetARN{}, false
	}
	scope := map[string]types.Scope{"regional": types.ScopeRegional, "global": types.ScopeCloudfront}[resource[0]]
	if scope == "" {
		return IPSetARN{}, false
	}
	return IPSetARN{Region: region, Scope: scope, Name: resource[2], ID: resource[3]}, true
}

// Addresses are family's (4 or 6) entries as the CIDRs AWS takes: always with a prefix, host bits
// cleared, no /0, deduplicated, at most MaxAddresses (static entries and the first bans kept).
func Addresses(entries []sg.DenylistEntry, family int) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, entry := range entries {
		address, prefix, _ := strings.Cut(entry.IP, "/")
		ip, err := netip.ParseAddr(address)
		if err != nil || map[bool]int{true: 4, false: 6}[ip.Is4()] != family {
			continue
		}
		bits, err := strconv.Atoi(prefix)
		if err != nil || bits < 0 {
			bits = ip.BitLen()
		}
		bits = min(bits, ip.BitLen())
		if bits == 0 {
			slog.Warn("scanner-guard-aws-waf: skipped an entry AWS WAF rejects", "ip", entry.IP)
			continue
		}
		cidr := netip.PrefixFrom(ip, bits).Masked().String()
		if !seen[cidr] {
			seen[cidr] = true
			out = append(out, cidr)
		}
	}
	if len(out) > MaxAddresses {
		slog.Warn("scanner-guard-aws-waf: more entries than an IP set holds, the last ones were left out", "entries", len(out))
		out = out[:MaxAddresses]
	}
	return out
}

// Sink is the package (it reads SCANNER_GUARD_AWS_WAF_*) and the denylist sink: register it and
// hand it to scanner-guard's Config.Sinks.
type Sink struct {
	configure []func(cfg *Config)
	config    Config
}

// New returns the sink. Configure functions run after the env is read.
func New(configure ...func(cfg *Config)) *Sink {
	s := &Sink{configure: configure}
	s.load(func(string) string { return "" })
	return s
}

func (s *Sink) load(env func(name string) string) {
	cfg := Config{
		IPv4ARN: strings.TrimSpace(env("SCANNER_GUARD_AWS_WAF_IPV4_ARN")),
		IPv6ARN: strings.TrimSpace(env("SCANNER_GUARD_AWS_WAF_IPV6_ARN")),
	}
	for _, configure := range s.configure {
		configure(&cfg)
	}
	s.config = cfg
}

// Register reads SCANNER_GUARD_AWS_WAF_*.
func (s *Sink) Register(app *laravel.Registrar) error {
	env := app.Env()
	s.load(func(name string) string { return env.String(name, "") })
	return nil
}

// Config returns the settings in use.
func (s *Sink) Config() Config { return s.config }

// Name is "aws-waf".
func (*Sink) Name() string { return "aws-waf" }

// Sync replaces each configured set with its family's entries, unless it already holds them. No
// ARN set, an invalid ARN, or an AWS error (e.g. a stale lock token) is returned; nothing is
// cached then, so the next sync retries.
func (s *Sink) Sync(ctx context.Context, entries []sg.DenylistEntry) error {
	if s.config.IPv4ARN == "" && s.config.IPv6ARN == "" {
		return errors.New("set SCANNER_GUARD_AWS_WAF_IPV4_ARN and/or SCANNER_GUARD_AWS_WAF_IPV6_ARN")
	}
	for family, arn := range map[int]string{4: s.config.IPv4ARN, 6: s.config.IPv6ARN} {
		if arn == "" {
			continue
		}
		if err := replaceSet(ctx, arn, Addresses(entries, family)); err != nil {
			return err
		}
	}
	return nil
}

func replaceSet(ctx context.Context, arn string, addresses []string) error {
	raw, err := json.Marshal(addresses)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	hash, key := hex.EncodeToString(sum[:]), HashKey+arn
	cache := sg.From(ctx).Cache(ctx)
	if synced, ok, err := cache.Get[string](ctx, key); err != nil {
		return err
	} else if ok && synced == hash {
		return nil
	}
	target, ok := ParseARN(arn)
	if !ok {
		return fmt.Errorf("not an AWS WAF IP set ARN: %s", arn)
	}

	// The SDK's default chain: AWS_* env vars, profile, EC2/ECS/EKS role.
	aws, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(target.Region))
	if err != nil {
		return fmt.Errorf("AWS WAF: %w", err)
	}
	client := wafv2.NewFromConfig(aws)
	set, err := client.GetIPSet(ctx, &wafv2.GetIPSetInput{Name: &target.Name, Id: &target.ID, Scope: target.Scope})
	if err != nil {
		return fmt.Errorf("AWS WAF: %w", err)
	}
	var description *string // left out, AWS would clear it
	if set.IPSet != nil && set.IPSet.Description != nil && *set.IPSet.Description != "" {
		description = set.IPSet.Description
	}
	if _, err := client.UpdateIPSet(ctx, &wafv2.UpdateIPSetInput{
		Name: &target.Name, Id: &target.ID, Scope: target.Scope, Addresses: addresses,
		Description: description, LockToken: set.LockToken,
	}); err != nil {
		return fmt.Errorf("AWS WAF: %w", err)
	}
	// ponytail: a year stands in for forever.
	return cache.Put(ctx, key, hash, 365*24*time.Hour)
}
