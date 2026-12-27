// Copyright Project Harbor Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	s3 "github.com/docker/distribution/registry/storage/driver/s3-aws"
)

type mockSTS struct {
	calls atomic.Int32
}

func (m *mockSTS) RoundTrip(req *http.Request) (*http.Response, error) {
	if !strings.HasPrefix(req.URL.Hostname(), "sts.") || req.FormValue("Action") != "AssumeRoleWithWebIdentity" || req.FormValue("WebIdentityToken") != "fixture" {
		return nil, fmt.Errorf("unexpected AWS request to %s", req.URL.Hostname())
	}
	n := m.calls.Add(1)
	expiry := time.Now().Add(time.Hour)
	if n == 1 {
		expiry = time.Now().Add(-time.Minute)
	}
	body := fmt.Sprintf(`<AssumeRoleWithWebIdentityResponse>
<AssumeRoleWithWebIdentityResult><Credentials>
<AccessKeyId>temporary%d</AccessKeyId><SecretAccessKey>test-secret</SecretAccessKey>
<SessionToken>session%d</SessionToken><Expiration>%s</Expiration>
</Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`, n, n, expiry.UTC().Format(time.RFC3339))
	return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
}

func TestS3CredentialSelection(t *testing.T) {
	for _, key := range []string{"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_ACCESS_KEY", "AWS_SECRET_KEY"} {
		t.Setenv(key, "")
	}
	dir := t.TempDir()
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/fixture")
	token := filepath.Join(dir, "token")
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", token)
	if err := os.WriteFile(token, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}

	sts := &mockSTS{}
	old := http.DefaultTransport
	http.DefaultTransport = sts
	t.Cleanup(func() { http.DefaultTransport = old })

	check := func(d *s3.Driver, key, token string) {
		t.Helper()
		signed, err := d.URLFor(context.Background(), "/blob", nil)
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(signed)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(u.Query().Get("X-Amz-Credential"), key+"/") || u.Query().Get("X-Amz-Security-Token") != token {
			t.Fatalf("unexpected signing identity for %s", key)
		}
	}
	params := s3.DriverParameters{Bucket: "fixture", Region: "us-west-2", Secure: true, V4Auth: true}
	newDriver := func() *s3.Driver {
		t.Helper()
		d, err := s3.New(params)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	d := newDriver()
	check(d, "temporary1", "session1")
	check(d, "temporary2", "session2")
	check(d, "temporary2", "session2")

	t.Setenv("AWS_ACCESS_KEY_ID", "environment")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "env-secret")
	check(newDriver(), "environment", "")
	params.AccessKey = "configured"
	if _, err := s3.New(params); err == nil {
		t.Fatal("accepted incomplete static credentials")
	}
	params.SecretKey = "test-secret"
	check(newDriver(), "configured", "")
	if sts.calls.Load() != 2 {
		t.Fatalf("expected two STS requests, got %d", sts.calls.Load())
	}
}
