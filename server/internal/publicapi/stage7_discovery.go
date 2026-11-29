//go:build linux && stage7_adapter_candidate

package publicapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
)

// Prepare a wrapper over the already pinned descriptor bytes. No
// second filesystem read or enrollment route. Existing discovery
// canonicalization is retained; the raw server hash is separate.
func Stage7PinnedDiscovery(raw []byte,hostname,version string,deployment [32]byte,enrollment ...bool)(func(http.Handler)(http.Handler,error),error){
	body,err:=deploymentBytes(raw,hostname)
	if err!=nil{return nil,err}
	var d publicDeployment
	if json.Unmarshal(body,&d)!=nil ||
		d.DeploymentID!=base64.RawURLEncoding.EncodeToString(deployment[:]) ||
		d.RelayOrigin!="https://"+hostname+":43871" ||
		d.AuthorityOrigin!="https://"+hostname+":43872"{
		return nil,errors.New("stage7 deployment mismatch")
	}
	return func(next http.Handler)(http.Handler,error){
		if next==nil{return nil,errors.New("stage7 handler missing")}
		return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
			switch r.URL.Path{
			case "/v1/hello":
				if len(enrollment)==1 && enrollment[0]{next.ServeHTTP(w,r);return}
				writeHello(w,hostname,version,false)
			case "/v1/devices/challenge","/v1/devices/register":
				if len(enrollment)==1 && enrollment[0]{next.ServeHTTP(w,r);return}
				w.WriteHeader(http.StatusForbidden)
			case "/v1/deployment":
				w.Header().Set("Cache-Control","no-store")
				if r.Method!=http.MethodGet || r.TLS==nil || r.URL.RawQuery!="" || r.URL.ForceQuery || len(r.Header.Values("Origin"))!=0{
					w.WriteHeader(http.StatusForbidden);return
				}
				w.Header().Set("Content-Type","application/json")
				_,_=w.Write(body)
			default:next.ServeHTTP(w,r)
			}
		}),nil
	},nil
}
