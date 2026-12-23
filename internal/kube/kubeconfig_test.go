package kube

import (
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const kc = `apiVersion: v1
kind: Config
current-context: lab
contexts:
- {name: lab, context: {cluster: c1, user: u1, namespace: default}}
- {name: other, context: {cluster: c1, user: u2}}
- {name: lost, context: {cluster: gone, user: u1}}
- {name: nobody, context: {cluster: c1, user: gone}}
clusters:
- {name: c1, cluster: {server: "SERVER", certificate-authority-data: CADATA}}
users:
- {name: u1, user: {token: s3cret-one}}
- {name: u2, user: {tokenFile: tok, token: stale}}
`

func write(t *testing.T, dir, name, s string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFromKubeconfig(t *testing.T) {
	var got string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
		if strings.Contains(r.URL.Path, "secret") {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	t.Cleanup(srv.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	dir := t.TempDir()
	good := strings.NewReplacer("SERVER", srv.URL, "CADATA", base64.StdEncoding.EncodeToString(ca)).Replace(kc)
	path := write(t, dir, "lab.yaml", good)
	write(t, dir, "tok", "from-a-file\n")
	none := func(Report) error { return nil }

	for context, want := range map[string]string{"": "Bearer s3cret-one", "lab": "Bearer s3cret-one", "other": "Bearer from-a-file"} {
		c, err := FromKubeconfig(path, context, "security", "app=kube-bench", "")
		if err != nil {
			t.Fatalf("%q: %v", context, err)
		}
		if err := c.Each(t.Context(), Vulnerabilities, none); err != nil || got != want {
			t.Errorf("%q: %v, signed in with the wrong credential", context, err)
		}
		if err := c.Each(t.Context(), Secrets, none); err == nil {
			t.Error("a redirect was followed")
		}
	}
	// the certificate is checked: against the wrong authority nothing is read
	noCA := write(t, dir, "noca.yaml", strings.Replace(good, "certificate-authority-data: ", "x: ", 1))
	c, err := FromKubeconfig(noCA, "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	got = ""
	if err := c.Each(t.Context(), Vulnerabilities, none); err == nil || got != "" {
		t.Error("an unknown certificate was accepted")
	}

	for what, bad := range map[string][2]string{
		"https":                    {srv.URL, "http://10.0.0.1:6443"},
		"insecure-skip-tls-verify": {"certificate-authority-data: ", "insecure-skip-tls-verify: true, x: "},
		"proxy-url":                {"certificate-authority-data: ", "proxy-url: 'http://p', x: "},
		"program":                  {"token: s3cret-one", "exec: {command: aws}"},
		"something other":          {"token: s3cret-one", "username: a, password: s3cret-one"},
		"impersonation":            {"token: s3cret-one", "token: s3cret-one, as-groups: [viewers]"},
		"(a password":              {"token: s3cret-one", "token: s3cret-one, act-as: viewer"},
		"same name":                {"users:\n", "users:\n- {name: u1, user: {token: s3cret-two}}\n"},
		"no token":                 {"token: s3cret-one", "token: ''"},
		"not a pair":               {"token: s3cret-one", "client-certificate-data: eA==, client-key-data: eA=="},
		"base64":                   {"token: s3cret-one", "client-certificate-data: '***'"},
		"no such context":          {"current-context: lab", "current-context: missing"},
		"cluster that is not":      {"current-context: lab", "current-context: lost"},
		"user that is not":         {"current-context: lab", "current-context: nobody"},
		"not valid YAML":           {"token: s3cret-one}", "token: s3cret-one"},
	} {
		p := write(t, dir, "bad.yaml", strings.Replace(good, bad[0], bad[1], 1))
		_, err := FromKubeconfig(p, "", "", "", "")
		if err == nil || !strings.Contains(err.Error(), what) {
			t.Errorf("%s: %v", what, err)
		}
		if err != nil && strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: the error shows the token", what)
		}
	}
	if _, err := FromKubeconfig(filepath.Join(dir, "missing"), "", "", "", ""); err == nil {
		t.Error("a missing file was read")
	}
	if _, err := FromKubeconfig(dir, "", "", "", ""); err == nil {
		t.Error("a folder was read")
	}
}
