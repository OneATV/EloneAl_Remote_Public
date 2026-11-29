package identity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"io"
	"net/http"
	"time"

	"elonealremote/server/internal/deviceid"
)

// Current pins are certificate metadata, not consent or session permission.
// Both rows come from one SQL snapshot; no relay assertion is accepted.
type peerPinRecord struct {
	id, status string
	deployment, key, der []byte
}

type peerPinLookup func(context.Context, string, string) ([2]peerPinRecord, error)

func NewPeerPinsHandler(db *sql.DB, rootDER []byte, deployment [32]byte) (http.Handler, error) {
	if db == nil {
		return nil, ErrTLSProvisioning
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil || !root.IsCA || root.CheckSignatureFrom(root) != nil {
		return nil, ErrTLSProvisioning
	}
	return newPeerPinsHandler(root, deployment, peerPinSQLLookup(db), time.Now)
}

// The routing certificate registry can only veto an independent grant.
// Both leaves must still match the current DER, CA, ID, and active row.
func CheckCurrentPeerPins(ctx context.Context,db *sql.DB,root *x509.Certificate,deployment [32]byte,viewer,host string,vpin,hpin [32]byte) error {
	if db==nil||root==nil||!deviceid.Valid(viewer)||!deviceid.Valid(host)||viewer==host||vpin==hpin||deployment==([32]byte{}){return ErrTLSProvisioning}
	records,err:=peerPinSQLLookup(db)(ctx,viewer,host)
	if err!=nil{return ErrTLSProvisioning}
	roots:=x509.NewCertPool()
	roots.AddCert(root)
	now:=time.Now()
	v,ve:=validatePeerPin(records[0],viewer,deployment,roots,now)
	h,he:=validatePeerPin(records[1],host,deployment,roots,now)
	if ve!=nil||he!=nil||v!=vpin||h!=hpin||ctx.Err()!=nil{return ErrTLSProvisioning}
	return nil
}

// CheckEnrollmentPin is a fresh negative veto for an X registration only.
// It cannot establish independent custody or grant eligibility.
func CheckEnrollmentPin(ctx context.Context, db *sql.DB, root *x509.Certificate, deployment [32]byte, id string, pin [32]byte) error {
	if db==nil || root==nil || !deviceid.Valid(id) || deployment==([32]byte{}) { return ErrTLSProvisioning }
	conn,err:=db.Conn(ctx)
	if err!=nil { return ErrTLSProvisioning }
	defer conn.Close()
	if checkPinConnection(ctx,conn)!=nil { return ErrTLSProvisioning }
	tx,err:=conn.BeginTx(ctx,&sql.TxOptions{Isolation:sql.LevelReadCommitted,ReadOnly:true})
	if err!=nil { return ErrTLSProvisioning }
	defer tx.Rollback()
	var r peerPinRecord
	if err:=tx.QueryRowContext(ctx,"SELECT d.public_device_id,d.status,c.deployment_id,c.tls_public_key,c.leaf_der FROM quick_devices d JOIN quick_device_tls c ON c.public_device_id=d.public_device_id WHERE d.public_device_id=?",id).Scan(&r.id,&r.status,&r.deployment,&r.key,&r.der);err!=nil { return ErrTLSProvisioning }
	roots:=x509.NewCertPool()
	roots.AddCert(root)
	actual,err:=validatePeerPin(r,id,deployment,roots,time.Now())
	if err!=nil || actual!=pin || ctx.Err()!=nil || tx.Commit()!=nil || ctx.Err()!=nil { return ErrTLSProvisioning }
	return nil
}

func peerPinSQLLookup(db *sql.DB) peerPinLookup {
	return func(ctx context.Context, viewer, host string) ([2]peerPinRecord, error) {
		var out [2]peerPinRecord
		conn,err:=db.Conn(ctx)
		if err!=nil{return out,ErrTLSProvisioning}
		defer conn.Close()
		if err:=checkPinConnection(ctx,conn);err!=nil{return out,err}
		tx,err:=conn.BeginTx(ctx,&sql.TxOptions{Isolation:sql.LevelReadCommitted,ReadOnly:true})
		if err!=nil{return out,ErrTLSProvisioning}
		defer tx.Rollback()
		rows, err := tx.QueryContext(ctx, "SELECT d.public_device_id, d.status, c.deployment_id, c.tls_public_key, c.leaf_der FROM quick_devices d JOIN quick_device_tls c ON c.public_device_id = d.public_device_id WHERE d.public_device_id IN (?, ?)", viewer, host)
		if err != nil { return out, err }
		defer rows.Close()
		var count int
		for rows.Next() {
			var r peerPinRecord
			if err := rows.Scan(&r.id, &r.status, &r.deployment, &r.key, &r.der); err != nil { return out, err }
			switch r.id {
			case viewer: out[0] = r
			case host: out[1] = r
			default: return out, ErrTLSProvisioning
			}
			count++
		}
		if err := rows.Err(); err != nil { return out, err }
		if count != 2 || out[0].id != viewer || out[1].id != host { return out, ErrTLSProvisioning }
		if rows.Close()!=nil||tx.Commit()!=nil||ctx.Err()!=nil{return out,ErrTLSProvisioning}
		return out, nil
	}
}

func checkPinConnection(ctx context.Context,conn *sql.Conn)error{
	var auto,readOnly uint8
	var isolation string
	if conn.QueryRowContext(ctx,"SELECT @@session.autocommit,@@session.transaction_isolation,@@session.transaction_read_only").Scan(&auto,&isolation,&readOnly)!=nil ||
		auto!=1 || readOnly!=0 || (isolation!="READ-COMMITTED"&&isolation!="REPEATABLE-READ"){return ErrTLSProvisioning}
	return nil
}

// Preflight the actual routing connection profile before consuming permit.
func CheckPeerPinReadProfile(ctx context.Context,db *sql.DB)error{
	if db==nil{return ErrTLSProvisioning}
	conn,err:=db.Conn(ctx)
	if err!=nil{return ErrTLSProvisioning}
	defer conn.Close()
	return checkPinConnection(ctx,conn)
}

func validatePeerPin(r peerPinRecord, expected string, deployment [32]byte, roots *x509.CertPool, now time.Time) ([32]byte, error) {
	if r.id != expected || r.status != "active" || !bytes.Equal(r.deployment, deployment[:]) || len(r.key) != 32 || len(r.der) == 0 || len(r.der) > 16384 {
		return [32]byte{}, ErrTLSProvisioning
	}
	leaf, err := x509.ParseCertificate(r.der)
	if err != nil { return [32]byte{}, ErrTLSProvisioning }
	key, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok || !bytes.Equal(key, r.key) || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return [32]byte{}, ErrTLSProvisioning
	}
	for _, use := range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "er-"+expected+".invalid", CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{use}}); err != nil {
			return [32]byte{}, ErrTLSProvisioning
		}
	}
	return sha256.Sum256(r.der), nil
}

func newPeerPinsHandler(root *x509.Certificate, deployment [32]byte, lookup peerPinLookup, now func() time.Time) (http.Handler, error) {
	if root == nil || deployment == [32]byte{} || lookup == nil || now == nil {
		return nil, ErrTLSProvisioning
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	// Bounded concurrent database work; not a fixed device limit.
	slots := make(chan struct{}, 16)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.TLS.DidResume ||
			len(r.TLS.PeerCertificates) != 1 || len(r.TLS.VerifiedChains) == 0 ||
			r.Method != http.MethodPost || r.URL.Path != "/v1/tls/pins" || r.URL.RawQuery != "" ||
			r.Header.Get("Content-Type") != "application/octet-stream" || len(r.Header.Values("Origin")) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.ContentLength != 50 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 50))
		if err != nil || len(body) != 50 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var request [32]byte
		copy(request[:], body[:32])
		viewer, host := string(body[32:41]), string(body[41:50])
		if request == [32]byte{} || !deviceid.Valid(viewer) || !deviceid.Valid(host) || viewer == host {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		peer := r.TLS.PeerCertificates[0]
		if peer == nil || (peer.VerifyHostname("er-"+viewer+".invalid") != nil && peer.VerifyHostname("er-"+host+".invalid") != nil) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		select {
		case slots <- struct{}{}: defer func(){ <-slots }()
		default: w.WriteHeader(http.StatusServiceUnavailable); return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		records, err := lookup(ctx, viewer, host)
		if err != nil || ctx.Err() != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		at := now()
		vp, ve := validatePeerPin(records[0], viewer, deployment, roots, at)
		hp, he := validatePeerPin(records[1], host, deployment, roots, at)
		if ve != nil || he != nil || vp == hp || (!bytes.Equal(peer.Raw, records[0].der) && !bytes.Equal(peer.Raw, records[1].der)) || ctx.Err() != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		out := make([]byte, 0, 146)
		out = append(out, deployment[:]...)
		out = append(out, body...)
		out = append(out, vp[:]...)
		out = append(out, hp[:]...)
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(out)
	}), nil
}
