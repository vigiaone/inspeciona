package kube

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"
)

// kubeconfig is the part of the file that is used. The cluster's keys that would weaken TLS are
// here only to be refused; of the user's, any but userKeys is.
type kubeconfig struct {
	Current  string `yaml:"current-context"`
	Contexts []struct {
		Name    string `yaml:"name"`
		Context struct {
			Cluster string `yaml:"cluster"`
			User    string `yaml:"user"`
		} `yaml:"context"`
	} `yaml:"contexts"`
	Clusters []struct {
		Name    string `yaml:"name"`
		Cluster struct {
			Server     string `yaml:"server"`
			CAFile     string `yaml:"certificate-authority"`
			CAData     string `yaml:"certificate-authority-data"`
			ServerName string `yaml:"tls-server-name"`
			Insecure   bool   `yaml:"insecure-skip-tls-verify"`
			Proxy      string `yaml:"proxy-url"`
		} `yaml:"cluster"`
	} `yaml:"clusters"`
	Users []struct {
		Name string         `yaml:"name"`
		User map[string]any `yaml:"user"`
	} `yaml:"users"`
}

// userKeys are the ones a user may have. Impersonation (as, as-groups...) is refused with the rest:
// left out silently, the requests would run without the limits it was there for.
var userKeys = []string{"token", "tokenFile", "client-certificate", "client-certificate-data", "client-key", "client-key-data"}

const (
	maxKubeconfig = 1 << 20
	connectWait   = 10 * time.Second
)

// FromKubeconfig is the cluster a context of a kubeconfig file names ("" = its current-context).
// Errors name the file's keys, never a value.
func FromKubeconfig(path, name, namespace, selector, container string) (*Cluster, error) {
	b, err := readSmall(path)
	if err != nil {
		return nil, err
	}
	var k kubeconfig
	if err := yaml.Unmarshal(b, &k); err != nil {
		return nil, errors.New("the kubeconfig is not valid YAML") // the parser's error can quote a line, and so a token
	}
	if name == "" {
		name = k.Current
	}
	var cluster, user string
	n := 0
	for _, c := range k.Contexts {
		if c.Name == name && name != "" {
			cluster, user = c.Context.Cluster, c.Context.User
			n++
		}
	}
	for _, c := range k.Clusters {
		if c.Name == cluster {
			n++
		}
	}
	for _, c := range k.Users {
		if c.Name == user {
			n++
		}
	}
	if n > 3 { // merging two would mix one's server or certificate with the other's
		return nil, errors.New("the kubeconfig has two contexts, clusters or users with the same name")
	}
	if cluster == "" || user == "" {
		return nil, errors.New("the kubeconfig has no such context (or no current-context), or it names no cluster and user")
	}
	dir := filepath.Dir(path)
	conf := &tls.Config{MinVersion: tls.VersionTLS12}
	out := &Cluster{Namespace: namespace, Selector: selector, Container: container}
	for _, c := range k.Clusters {
		if c.Name != cluster {
			continue
		}
		x := c.Cluster
		u, err := url.Parse(x.Server)
		switch {
		case err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "":
			return nil, errors.New("the kubeconfig's server must be an https URL")
		case x.Insecure:
			return nil, errors.New("the kubeconfig has insecure-skip-tls-verify: give the cluster's certificate authority instead")
		case x.Proxy != "":
			return nil, errors.New("the kubeconfig has proxy-url, which is not supported")
		}
		out.URL, conf.ServerName = strings.TrimRight(x.Server, "/"), x.ServerName
		ca, err := dataOrFile(dir, x.CAData, x.CAFile, "certificate-authority")
		if err != nil {
			return nil, err
		}
		if ca != nil { // without one, the system's authorities
			conf.RootCAs = x509.NewCertPool()
			if !conf.RootCAs.AppendCertsFromPEM(ca) {
				return nil, errors.New("the kubeconfig's certificate-authority has no certificate")
			}
		}
	}
	if out.URL == "" {
		return nil, errors.New("the kubeconfig's context names a cluster that is not in it")
	}
	found := false
	for _, c := range k.Users {
		if c.Name != user {
			continue
		}
		found = true
		x := map[string]string{}
		for key, v := range c.User {
			if key == "exec" || key == "auth-provider" {
				return nil, errors.New("the kubeconfig's user signs in with a program (exec or auth-provider): use a service account's token")
			}
			text, ok := v.(string)
			if !ok || !slices.Contains(userKeys, key) {
				return nil, errors.New("the kubeconfig's user has something other than a token, a token file or a client certificate (a password or impersonation, for example): use a service account's token")
			}
			x[key] = text
		}
		if x["tokenFile"] != "" { // it wins over token, as in kubectl
			out.TokenFile = beside(dir, x["tokenFile"])
		} else {
			out.Token = strings.TrimSpace(x["token"])
		}
		cert, err := dataOrFile(dir, x["client-certificate-data"], x["client-certificate"], "client-certificate")
		if err != nil {
			return nil, err
		}
		key, err := dataOrFile(dir, x["client-key-data"], x["client-key"], "client-key")
		if err != nil {
			return nil, err
		}
		if cert != nil || key != nil {
			pair, err := tls.X509KeyPair(cert, key)
			if err != nil {
				return nil, errors.New("the kubeconfig's client-certificate and client-key are not a pair")
			}
			conf.Certificates = []tls.Certificate{pair}
		}
		if out.Token == "" && out.TokenFile == "" && cert == nil {
			return nil, errors.New("the kubeconfig's user has no token and no client-certificate")
		}
	}
	if !found {
		return nil, errors.New("the kubeconfig's context names a user that is not in it")
	}
	out.Client = client(conf)
	return out, nil
}

// client never follows a redirect: the token goes to the API server only. Connecting has a short
// limit of its own, so a cluster that can't be reached leaves time for the others.
func client(conf *tls.Config) *http.Client {
	return &http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{TLSClientConfig: conf,
		DialContext: (&net.Dialer{Timeout: connectWait}).DialContext, TLSHandshakeTimeout: connectWait},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func beside(dir, path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(dir, path) // as kubectl does
}

// dataOrFile is a key's base64 -data, or the file it names; nil when it has neither.
func dataOrFile(dir, data, file, key string) ([]byte, error) {
	if data != "" {
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(data))
		if err != nil {
			return nil, fmt.Errorf("the kubeconfig's %s-data is not base64", key)
		}
		return b, nil
	}
	if file == "" {
		return nil, nil
	}
	return readSmall(beside(dir, file))
}

func readSmall(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxKubeconfig {
		return nil, fmt.Errorf("%s is not a small file", path)
	}
	return os.ReadFile(path) // #nosec G304 -- the file the operator named
}
