package publicapi

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
)

const deploymentLimit = 64 << 10

type publicDeployment struct {
	RelayOrigin string `json:"relay_origin"`
	AuthorityOrigin string `json:"authority_origin"`
	AuthorityHTTPSRoot string `json:"authority_https_root"`
	EndpointCA string `json:"endpoint_ca"`
	DeploymentID string `json:"deployment_id"`
}

func deploymentOrigin(raw, hostname string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.User == nil &&
		u.Hostname() == hostname && hostname != "" && net.ParseIP(hostname) == nil &&
		!strings.HasSuffix(hostname, ".") && u.RawQuery == "" && !u.ForceQuery &&
		u.Fragment == "" && u.RawPath == "" && (u.Path == "" || u.Path == "/")
}

func deploymentBytes(data []byte, hostname string) ([]byte,error) {
	if len(data) == 0 || len(data) > deploymentLimit { return nil, errors.New("deployment config size invalid") }
	var cfg publicDeployment
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&cfg); err != nil { return nil, errors.New("invalid deployment JSON") }
	if d.Decode(new(any)) != io.EOF { return nil, errors.New("trailing deployment JSON") }
	if !deploymentOrigin(cfg.RelayOrigin, hostname) || !deploymentOrigin(cfg.AuthorityOrigin, hostname) {
		return nil, errors.New("deployment origins must match configured DNS hostname")
	}
	for _, value := range []string{cfg.AuthorityHTTPSRoot,cfg.EndpointCA} {
		der, err := base64.RawURLEncoding.DecodeString(value)
		if err != nil || len(der) == 0 || len(der) > 16384 || base64.RawURLEncoding.EncodeToString(der) != value {
			return nil, errors.New("invalid deployment root")
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil || !cert.IsCA || cert.CheckSignatureFrom(cert) != nil { return nil, errors.New("invalid deployment CA") }
	}
	id, err := base64.RawURLEncoding.DecodeString(cfg.DeploymentID)
	if err != nil || len(id) != 32 || bytes.Equal(id,make([]byte,32)) || base64.RawURLEncoding.EncodeToString(id) != cfg.DeploymentID {
		return nil, errors.New("invalid deployment ID")
	}
	// Publish only these five public fields, never raw arbitrary file data.
	return json.Marshal(cfg)
}

// WithDeploymentDiscovery publishes administrator-provisioned public metadata
// only on the existing HTTPS listener. It is not independent of the first
// contact HTTPS origin, and is not a session authority.
func WithDeploymentDiscovery(next http.Handler, path, hostname string) (http.Handler,error) {
	if next == nil { return nil, errors.New("missing HTTPS handler") }
	f, err := os.Open(path)
	if err != nil { return nil, err }
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() { return nil, errors.New("deployment file is not regular") }
	data, err := io.ReadAll(io.LimitReader(f,deploymentLimit+1))
	if err != nil { return nil,err }
	body, err := deploymentBytes(data,hostname)
	if err != nil { return nil,err }
	return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		if r.URL.Path != "/v1/deployment" { next.ServeHTTP(w,r); return }
		w.Header().Set("Cache-Control","no-store")
		if r.Method != http.MethodGet || r.TLS == nil || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Origin")) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type","application/json")
		_,_ = w.Write(body)
	}),nil
}
