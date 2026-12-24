package oraclecloud_test

import (
	"testing"

	"github.com/fastabc/fastcert/dns/libdns/oraclecloud"
)

func TestOracleCloudConstruct(t *testing.T) {
	if err := oraclecloud.Register(); err != nil {
		t.Fatal(err)
	}
	if oraclecloud.Descriptor().Name != "oraclecloud" {
		t.Fatal("unexpected descriptor name")
	}
	if _, err := oraclecloud.New(map[string]string{"region": "us-ashburn-1"}); err != nil {
		t.Fatalf("New: %v", err)
	}
}
