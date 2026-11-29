// Offline, public-material-only planner for the closed attended pilot.
// It never connects to MySQL, starts a service, or creates eligibility.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

type manifest struct {
	Deployment string `json:"deployment"`
	EndpointCA string `json:"endpoint_ca"`
	Epoch uint64 `json:"epoch"`
	InventoryVerified bool `json:"inventory_verified"`
	Devices []device `json:"devices"`
}
type device struct {
	ID string `json:"id"`
	LeafDER string `json:"leaf_der"`
}
type binding struct {
	id string
	installation [16]byte
	pin [32]byte
}
type result struct {
	seed []byte
	permit []byte
	activation []byte
}

func readBounded(path string, max int64) ([]byte,error) {
	f,err:=os.Open(path)
	if err!=nil {return nil,err}
	defer f.Close()
	st,err:=f.Stat()
	if err!=nil || !st.Mode().IsRegular() {return nil,errors.New("regular input file required")}
	b,err:=io.ReadAll(io.LimitReader(f,max+1))
	if err!=nil || len(b)==0 || int64(len(b))>max {return nil,errors.New("invalid input length")}
	return b,nil
}
func decode(s string,n int) ([]byte,error) {
	b,err:=base64.RawURLEncoding.DecodeString(s)
	if err!=nil || len(b)!=n || base64.RawURLEncoding.EncodeToString(b)!=s {return nil,errors.New("invalid encoded field")}
	return b,nil
}
func validID(id string) bool {
	if len(id)!=9 || id[0]=='0' {return false}
	for _,c:=range []byte(id) {if c<'0'||c>'9' {return false}}
	return true
}
func plan(m manifest, now time.Time, random io.Reader) (result,error) {
	var out result
	if !m.InventoryVerified || m.Epoch==0 || len(m.Devices)<2 || len(m.Devices)>32 {
		return out,errors.New("verified closed cohort of 2..32 installations required")
	}
	dep,err:=decode(m.Deployment,32)
	if err!=nil || bytes.Equal(dep,make([]byte,32)) {return out,errors.New("invalid deployment")}
	rootDER,err:=base64.RawURLEncoding.DecodeString(m.EndpointCA)
	if err!=nil || len(rootDER)==0 || len(rootDER)>16384 || base64.RawURLEncoding.EncodeToString(rootDER)!=m.EndpointCA {return out,errors.New("invalid root")}
	root,err:=x509.ParseCertificate(rootDER)
	if err!=nil || !root.IsCA || !root.BasicConstraintsValid || root.KeyUsage&x509.KeyUsageCertSign==0 ||
		root.CheckSignatureFrom(root)!=nil || now.Before(root.NotBefore) || !now.Before(root.NotAfter) {
		return out,errors.New("invalid endpoint CA")
	}
	if _,ok:=root.PublicKey.(ed25519.PublicKey);!ok {return out,errors.New("wrong CA key type")}
	roots:=x509.NewCertPool()
	roots.AddCert(root)
	ids:=map[string]bool{}
	keys:=map[[32]byte]bool{}
	pins:=map[[32]byte]bool{}
	installations:=map[[16]byte]bool{}
	bindings:=make([]binding,0,len(m.Devices))
	for _,d:=range m.Devices {
		if !validID(d.ID) || ids[d.ID] {return out,errors.New("invalid or duplicate routing ID")}
		ids[d.ID]=true
		der,err:=readBounded(d.LeafDER,16384)
		if err!=nil {return out,err}
		leaf,err:=x509.ParseCertificate(der)
		name:="er-"+d.ID+".invalid"
		if err!=nil || leaf.IsCA || !leaf.BasicConstraintsValid || leaf.KeyUsage&x509.KeyUsageDigitalSignature==0 ||
			len(leaf.DNSNames)!=1 || leaf.DNSNames[0]!=name {
			return out,errors.New("wrong installation certificate")
		}
		pub,ok:=leaf.PublicKey.(ed25519.PublicKey)
		if !ok || len(pub)!=32 {return out,errors.New("wrong endpoint key type")}
		for _,usage:=range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth,x509.ExtKeyUsageServerAuth} {
			if _,err:=leaf.Verify(x509.VerifyOptions{Roots:roots,DNSName:name,CurrentTime:now,KeyUsages:[]x509.ExtKeyUsage{usage}});err!=nil {
				return out,errors.New("untrusted or expired installation certificate")
			}
		}
		var key [32]byte
		copy(key[:],pub)
		pin:=sha256.Sum256(der)
		if keys[key] || pins[pin] {return out,errors.New("duplicate endpoint key or leaf")}
		keys[key],pins[pin]=true,true
		var i [16]byte
		if _,err:=io.ReadFull(random,i[:]);err!=nil || i==([16]byte{}) || installations[i] {
			return out,errors.New("installation identity allocation failed")
		}
		installations[i]=true
		bindings=append(bindings,binding{d.ID,i,pin})
	}
	// All variable SQL literals are either validated ASCII digits, numeric
	// uint64 values or hex. Initial creation only, no replacement/upsert.
	// The separately reviewed administrative operation must establish
	// eligibility; this plan creates only unknown records and quarantine.
	var sql bytes.Buffer
	fmt.Fprintln(&sql,"-- CLOSED PILOT INITIAL DENY-ONLY INVENTORY PLAN; REVIEW BEFORE APPLYING.")
	fmt.Fprintln(&sql,"-- Use a fresh dedicated schema, fail on first error, never mysql --force.")
	fmt.Fprintln(&sql,"START TRANSACTION;")
	fmt.Fprintf(&sql,"INSERT INTO eloneal_authority.session_meta (deployment_id,epoch,policy_revision,quarantined) VALUES (X'%s',%d,1,1);\n",hex.EncodeToString(dep),m.Epoch)
	for _,b:=range bindings {
		fmt.Fprintf(&sql,"INSERT INTO eloneal_authority.session_installations (installation_id,deployment_id,routing_id,generation,leaf_sha256,state,history_verified,exclusivity_verified) VALUES (X'%x',X'%x','%s',1,X'%x',0,0,0);\n",b.installation,dep,b.id,b.pin)
	}
	fmt.Fprintln(&sql,"COMMIT;")
	out.seed=sql.Bytes()
	// Provide exact independent bindings for the administrative operation.
	// Deliberately false: the operator must review original inventory and
	// continuity, not merely accept generated IDs or certificate metadata.
	type activationDevice struct {
		ID string `json:"id"`
		Installation string `json:"installation"`
		Leaf string `json:"leaf_sha256"`
	}
	type activationManifest struct {
		Deployment string `json:"deployment"`
		Epoch uint64 `json:"epoch"`
		Revision uint64 `json:"revision"`
		Operation string `json:"operation"`
		Confirmed bool `json:"independent_inventory_confirmed"`
		Devices []activationDevice `json:"devices"`
	}
	var operation [16]byte
	if _,err:=io.ReadFull(random,operation[:]);err!=nil || operation==([16]byte{}) {
		return result{},errors.New("operation identity allocation failed")
	}
	a:=activationManifest{Deployment:hex.EncodeToString(dep),Epoch:m.Epoch,Revision:1,Operation:hex.EncodeToString(operation[:])}
	for _,b:=range bindings {
		a.Devices=append(a.Devices,activationDevice{b.id,hex.EncodeToString(b.installation[:]),hex.EncodeToString(b.pin[:])})
	}
	out.activation,err=json.MarshalIndent(a,"","  ")
	if err!=nil {return result{},err}
	// A prepared permit is not an admission; do not place it into the gate
	// directory until continuity and independent review are established.
	out.permit=make([]byte,len("ELONEAL-CLOSED-PILOT/1\x00")+40)
	n:=copy(out.permit,[]byte("ELONEAL-CLOSED-PILOT/1\x00"))
	copy(out.permit[n:n+32],dep)
	binary.BigEndian.PutUint64(out.permit[n+32:],m.Epoch)
	return out,nil
}
func writeNew(path string,b []byte)error {
	f,err:=os.OpenFile(path,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
	if err!=nil {return err}
	_,err=f.Write(b)
	return errors.Join(err,f.Sync(),f.Close())
}
func run(input,output string) error {
	b,err:=readBounded(input,65536)
	if err!=nil {return err}
	var m manifest
	d:=json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err:=d.Decode(&m);err!=nil {return err}
	if err:=d.Decode(new(any));err!=io.EOF {return errors.New("trailing manifest content")}
	r,err:=plan(m,time.Now(),rand.Reader)
	if err!=nil {return err}
	if err:=os.Mkdir(output,0700);err!=nil {return err}
	if err:=writeNew(filepath.Join(output,"initial-inventory.sql"),r.seed);err!=nil {return err}
	if err:=writeNew(filepath.Join(output,"activation.pending.json"),r.activation);err!=nil {return err}
	return writeNew(filepath.Join(output,"startup-permit.pending"),r.permit)
}
func main(){
	input:=flag.String("manifest","","administrator-verified public inventory JSON")
	output:=flag.String("out","","new protected output directory")
	flag.Parse()
	if *input=="" || *output=="" {
		fmt.Fprintln(os.Stderr,"manifest and out required")
		os.Exit(2)
	}
	if err:=run(*input,*output);err!=nil {
		fmt.Fprintln(os.Stderr,"pilot plan rejected:",err)
		os.Exit(1)
	}
	fmt.Println("Deny-only inventory and pending startup permit prepared; no DB or service changed.")
}
