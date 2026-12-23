// Package kube reads what the Trivy Operator and kube-bench left in the cluster: the operator's
// reports (custom resources) and the log of each node's latest kube-bench pod. GET only, with the
// pod's own service account or, for another cluster, a kubeconfig. Dir reads the same from files, for tests and for looking at an
// archived day.
package kube

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Reports by their resource name in the operator's API group.
const (
	Vulnerabilities = "vulnerabilityreports"
	Secrets         = "exposedsecretreports"
	ConfigAudit     = "configauditreports"
	RBACAssessment  = "rbacassessmentreports"
	ClusterRBAC     = "clusterrbacassessmentreports"
	Compliance      = "clustercompliancereports"
)

// Reader gives each report of a kind to fn, one at a time (all of them together are tens of
// megabytes), and the last benchmark run of each node.
type Reader interface {
	Each(ctx context.Context, resource string, fn func(Report) error) error
	Benchmarks(ctx context.Context) ([]Benchmark, error)
}

// Report is the part of the operator's custom resources that is used.
type Report struct {
	Metadata struct {
		Name        string            `json:"name"`
		Namespace   string            `json:"namespace"`
		Labels      map[string]string `json:"labels"`
		Annotations map[string]string `json:"annotations"`
		Created     time.Time         `json:"creationTimestamp"`
	} `json:"metadata"`
	Report struct {
		Artifact struct {
			Repository string `json:"repository"`
			Tag        string `json:"tag"`
			Digest     string `json:"digest"`
		} `json:"artifact"`
		Registry struct {
			Server string `json:"server"`
		} `json:"registry"`
		OS struct {
			Family string `json:"family"`
			Name   string `json:"name"`
		} `json:"os"`
		Vulnerabilities []struct {
			ID        string  `json:"vulnerabilityID"`
			Resource  string  `json:"resource"`
			Installed string  `json:"installedVersion"`
			Fixed     string  `json:"fixedVersion"`
			Severity  string  `json:"severity"`
			Title     string  `json:"title"`
			PURL      string  `json:"packagePURL"`
			Score     float64 `json:"score"`
		} `json:"vulnerabilities"`
		// the text that matched ("match") is not read: it is the secret
		Secrets []struct {
			Rule     string `json:"ruleID"`
			Severity string `json:"severity"`
			Title    string `json:"title"`
			Target   string `json:"target"`
		} `json:"secrets"`
		// messages is not read: it can quote values from the object
		Checks []struct {
			ID       string `json:"checkID"`
			Severity string `json:"severity"`
			Title    string `json:"title"`
			Success  bool   `json:"success"`
		} `json:"checks"`
	} `json:"report"`
	Status struct {
		Summary *struct {
			Pass int `json:"passCount"`
			Fail int `json:"failCount"`
		} `json:"summary"`
		SummaryReport struct {
			Controls []struct {
				ID       string `json:"id"`
				Name     string `json:"name"`
				Severity string `json:"severity"`
				Fail     int    `json:"totalFail"`
			} `json:"controlCheck"`
		} `json:"summaryReport"`
		Updated time.Time `json:"updateTimestamp"`
	} `json:"status"`
}

// Benchmark is one node's kube-bench result: its own JSON (Controls), or the shorter form that
// keeps only what did not pass (checks).
type Benchmark struct {
	Node   string    `json:"node"`
	Run    time.Time `json:"run"`
	Totals struct {
		Pass int `json:"total_pass"`
		Fail int `json:"total_fail"`
		Warn int `json:"total_warn"`
	} `json:"Totals"`
	Checks []struct {
		ID     string `json:"id"`
		Status string `json:"status"`
		Desc   string `json:"desc"`
	} `json:"checks"`
	Controls []struct {
		Tests []struct {
			Results []struct {
				ID     string `json:"test_number"`
				Status string `json:"status"`
				Desc   string `json:"test_desc"`
			} `json:"results"`
		} `json:"tests"`
	} `json:"Controls"`
}

const (
	pageSize  = 10       // reports in one answer: the largest is about 1.5 MB
	maxAnswer = 64 << 20 // bytes of one answer
	maxLog    = 4 << 20  // bytes of one pod's log
	maxPages  = 5000     // of one kind: 50,000 reports
	saDir     = "/var/run/secrets/kubernetes.io/serviceaccount"
	group     = "/apis/aquasecurity.github.io/v1alpha1/"
)

// Cluster reads from the API server.
type Cluster struct {
	URL       string
	Client    *http.Client
	Token     string // a kubeconfig's; else TokenFile
	TokenFile string // read on each request: the kubelet renews it
	// where kube-bench runs
	Namespace, Selector, Container string
}

// InCluster is the cluster this pod runs in.
func InCluster(namespace, selector, container string) (*Cluster, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("not inside a cluster (no KUBERNETES_SERVICE_HOST); --from reads a folder instead")
	}
	ca, err := os.ReadFile(saDir + "/ca.crt")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("the service account's ca.crt has no certificate")
	}
	return &Cluster{URL: "https://" + net.JoinHostPort(host, port), TokenFile: saDir + "/token",
		Namespace: namespace, Selector: selector, Container: container,
		Client: client(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12})}, nil
}

// errStatus is an answer that is not 200.
type errStatus int

func (e errStatus) Error() string { return fmt.Sprintf("the API server answered %d", int(e)) }

func (c *Cluster) get(ctx context.Context, path string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL+path, nil)
	if err != nil {
		return nil, err
	}
	token := c.Token
	if token == "" && c.TokenFile != "" {
		tok, err := os.ReadFile(c.TokenFile)
		if err != nil {
			return nil, err
		}
		token = strings.TrimSpace(string(tok))
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := c.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, errStatus(res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errors.New("the answer is too large")
	}
	return b, err
}

// Each reads the list in pages. An expired page token (410) is an error: half a list is never
// taken for a whole one.
func (c *Cluster) Each(ctx context.Context, resource string, fn func(Report) error) error {
	next := ""
	for range maxPages {
		q := url.Values{"limit": {fmt.Sprint(pageSize)}}
		if next != "" {
			q.Set("continue", next)
		}
		b, err := c.get(ctx, group+resource+"?"+q.Encode(), maxAnswer)
		if err != nil {
			return err
		}
		var page struct {
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Items []Report `json:"items"`
		}
		if err := json.Unmarshal(b, &page); err != nil {
			return fmt.Errorf("%s: %w", resource, err)
		}
		for _, r := range page.Items {
			if err := fn(r); err != nil {
				return err
			}
		}
		if page.Metadata.Continue == "" {
			return nil
		}
		if page.Metadata.Continue == next {
			break
		}
		next = page.Metadata.Continue
	}
	return fmt.Errorf("%s: the list does not end", resource)
}

// Benchmarks reads the log of the newest finished kube-bench pod of each node (label "node").
func (c *Cluster) Benchmarks(ctx context.Context) ([]Benchmark, error) {
	base := "/api/v1/namespaces/" + url.PathEscape(c.Namespace) + "/pods"
	b, err := c.get(ctx, base+"?"+url.Values{"labelSelector": {c.Selector}}.Encode(), maxAnswer)
	if err != nil {
		return nil, err
	}
	type pod struct {
		Metadata struct {
			Name    string            `json:"name"`
			Labels  map[string]string `json:"labels"`
			Created time.Time         `json:"creationTimestamp"`
		} `json:"metadata"`
		Spec struct {
			Node string `json:"nodeName"`
		} `json:"spec"`
		Status struct {
			Phase string `json:"phase"`
		} `json:"status"`
	}
	var list struct {
		Items []pod `json:"items"`
	}
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("pods: %w", err)
	}
	newest := map[string]pod{}
	for _, p := range list.Items {
		node := p.Metadata.Labels["node"]
		if node == "" {
			node = p.Spec.Node
		}
		if p.Status.Phase == "Succeeded" && node != "" && !p.Metadata.Created.Before(newest[node].Metadata.Created) {
			newest[node] = p
		}
	}
	out := []Benchmark{}
	for node, p := range newest {
		q := url.Values{}
		if c.Container != "" {
			q.Set("container", c.Container)
		}
		b, err := c.get(ctx, base+"/"+url.PathEscape(p.Metadata.Name)+"/log?"+q.Encode(), maxLog)
		if err != nil {
			return nil, fmt.Errorf("the log of a kube-bench pod: %w", err)
		}
		r, err := parseLog(b)
		if err != nil {
			return nil, err
		}
		r.Node, r.Run = node, p.Metadata.Created
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Node < out[j].Node })
	return out, nil
}

// Ran says whether the benchmark checked anything: an empty result is not a clean node.
func (b Benchmark) Ran() bool { return b.Totals.Pass+b.Totals.Fail+b.Totals.Warn > 0 }

// parseLog is the JSON of a kube-bench log: the whole log, or its one line that is a result.
func parseLog(b []byte) (Benchmark, error) {
	var r Benchmark
	if json.Unmarshal(b, &r) == nil && r.Ran() {
		return r, nil
	}
	for line := range bytes.Lines(b) {
		var r Benchmark
		if bytes.HasPrefix(line, []byte("{")) && json.Unmarshal(line, &r) == nil && r.Ran() {
			return r, nil
		}
	}
	return Benchmark{}, errors.New("a kube-bench log has no result")
}

// Dir reads <resource>.jsonl.gz and kube-bench.jsonl.gz from a folder, one report per line.
type Dir string

func (d Dir) lines(name string, fn func([]byte) error) error {
	f, err := os.Open(filepath.Join(string(d), name+".jsonl.gz")) // #nosec G304 -- the folder the operator named
	if err != nil {
		return err
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	sc := bufio.NewScanner(z)
	sc.Buffer(nil, 16<<20)
	for sc.Scan() {
		if err := fn(sc.Bytes()); err != nil {
			return err
		}
	}
	return sc.Err()
}

// Each implements Reader.
func (d Dir) Each(_ context.Context, resource string, fn func(Report) error) error {
	return d.lines(resource, func(b []byte) error {
		var r Report
		if err := json.Unmarshal(b, &r); err != nil {
			return fmt.Errorf("%s: %w", resource, err)
		}
		return fn(r)
	})
}

// Benchmarks implements Reader.
func (d Dir) Benchmarks(context.Context) ([]Benchmark, error) {
	out := []Benchmark{}
	err := d.lines("kube-bench", func(b []byte) error {
		var r Benchmark
		if err := json.Unmarshal(b, &r); err != nil {
			return fmt.Errorf("kube-bench: %w", err)
		}
		out = append(out, r)
		return nil
	})
	return out, err
}
