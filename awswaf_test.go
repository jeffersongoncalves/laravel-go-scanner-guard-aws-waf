package scannerguardawswaf_test

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/wafv2"
	"github.com/aws/aws-sdk-go-v2/service/wafv2/types"
	laravel "go.laravel.com"
	"go.laravel.com/laraveltest"

	sg "github.com/jeffersongoncalves/laravel-go-scanner-guard"
	sgawswaf "github.com/jeffersongoncalves/laravel-go-scanner-guard-aws-waf"
)

func entries(ips ...string) []sg.DenylistEntry {
	out := make([]sg.DenylistEntry, len(ips))
	for i, ip := range ips {
		out[i] = sg.DenylistEntry{IP: ip, Reason: "static"}
	}
	return out
}

func TestARNs(t *testing.T) {
	arn, ok := sgawswaf.ParseARN("arn:aws:wafv2:sa-east-1:123456789012:regional/ipset/scanner-guard-v4/a1b2-c3")
	if !ok || arn != (sgawswaf.IPSetARN{Region: "sa-east-1", Scope: types.ScopeRegional, Name: "scanner-guard-v4", ID: "a1b2-c3"}) {
		t.Errorf("arn = %+v", arn)
	}
	if arn, _ := sgawswaf.ParseARN("arn:aws:wafv2:us-east-1:123456789012:global/ipset/x/y"); arn.Scope != types.ScopeCloudfront {
		t.Errorf("global = %+v", arn)
	}
	for _, bad := range []string{"arn:aws:s3:::bucket", "arn:aws:wafv2:us-east-1:123:regional/webacl/x/y"} {
		if _, ok := sgawswaf.ParseARN(bad); ok {
			t.Errorf("%s parsed", bad)
		}
	}
}

func TestAddressesByFamilyWithPrefixesAndClearedHostBits(t *testing.T) {
	list := entries("10.1.2.3/8", "203.0.113.7", "0.0.0.0/0", "2001:db8::1", "2001:db8:abcd::5/32", "10.9.9.9/8")
	if got := sgawswaf.Addresses(list, 4); !slices.Equal(got, []string{"10.0.0.0/8", "203.0.113.7/32"}) {
		t.Errorf("v4 = %v", got)
	}
	if got := sgawswaf.Addresses(list, 6); !slices.Equal(got, []string{"2001:db8::1/128", "2001:db8::/32"}) {
		t.Errorf("v6 = %v", got)
	}
	var many []string
	for n := range sgawswaf.MaxAddresses + 5 {
		many = append(many, fmt.Sprintf("10.%d.%d.%d", n>>16&255, n>>8&255, n&255))
	}
	if kept := sgawswaf.Addresses(entries(many...), 4); len(kept) != sgawswaf.MaxAddresses || kept[0] != "10.0.0.0/32" {
		t.Errorf("kept %d, first %s", len(kept), kept[0])
	}
}

func newApp(t *testing.T, sink *sgawswaf.Sink) *laraveltest.Client {
	t.Helper()
	return laraveltest.New(t, laravel.Options{Packages: []laravel.Package{
		sg.New(func(cfg *sg.Config) { cfg.Sinks = append(cfg.Sinks, sink) }), sink,
	}})
}

func TestWithoutAnARNTheSyncFails(t *testing.T) {
	client := newApp(t, sgawswaf.New())
	sinks := sg.From(client.Context()).Sinks()
	if len(sinks) != 1 || sinks[0].Name() != "aws-waf" {
		t.Fatalf("sinks = %v", sinks)
	}
	if err := sinks[0].Sync(client.Context(), nil); err == nil || !strings.Contains(err.Error(), "ARN") {
		t.Errorf("err = %v", err)
	}
}

// Against Moto, a mock of AWS:
//
//	docker run --rm -p 5555:5000 motoserver/moto
//	MOTO_URL=http://localhost:5555 go test ./...
func TestReplacesAnIPSetOnMoto(t *testing.T) {
	moto := os.Getenv("MOTO_URL")
	if moto == "" {
		t.Skip("MOTO_URL not set")
	}
	t.Setenv("AWS_ENDPOINT_URL", moto)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	cfg, err := awsconfig.LoadDefaultConfig(t.Context(), awsconfig.WithRegion("us-east-1"))
	if err != nil {
		t.Fatal(err)
	}
	waf := wafv2.NewFromConfig(cfg)
	created, err := waf.CreateIPSet(t.Context(), &wafv2.CreateIPSetInput{
		Name: aws.String("scanner-guard-v4"), Scope: types.ScopeRegional, IPAddressVersion: types.IPAddressVersionIpv4,
		Addresses: []string{}, Description: aws.String("keep me"),
	})
	if err != nil {
		t.Fatal(err)
	}

	sink := sgawswaf.New(func(c *sgawswaf.Config) { c.IPv4ARN = *created.Summary.ARN })
	client := newApp(t, sink)
	if err := sink.Sync(client.Context(), entries("10.1.2.3/8", "203.0.113.7", "2001:db8::1")); err != nil {
		t.Fatal(err)
	}

	set, err := waf.GetIPSet(t.Context(), &wafv2.GetIPSetInput{Name: aws.String("scanner-guard-v4"), Id: created.Summary.Id, Scope: types.ScopeRegional})
	if err != nil {
		t.Fatal(err)
	}
	got := slices.Sorted(slices.Values(set.IPSet.Addresses))
	if !slices.Equal(got, []string{"10.0.0.0/8", "203.0.113.7/32"}) || *set.IPSet.Description != "keep me" {
		t.Errorf("set = %v %q", got, *set.IPSet.Description)
	}
}
