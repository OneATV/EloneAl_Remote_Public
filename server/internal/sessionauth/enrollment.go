package sessionauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"io"
	"net/http"
	"time"

	"elonealremote/server/internal/deviceid"
)

// EnrollmentPath accepts only a pending installation registration.
// A receipt is never eligibility, consent, a lease or permission.
const EnrollmentPath = "/v1/installations/enroll"

type enrollment struct {
	id string
	pin, key [32]byte
}

type enrollmentWriter func(context.Context, enrollment) error

// NewEnrollmentHandler mounts only the quarantined initial intake.
// The separate registry check is negative-only, not installation history.
func NewEnrollmentHandler(db *sql.DB, root *x509.Certificate, deployment Token, epoch uint64, veto func(context.Context, string, [32]byte) error) (http.Handler, error) {
	if db == nil || epoch == 0 || veto == nil {
		return nil, ErrDenied
	}
	return newEnrollmentHandler(root, deployment, func(ctx context.Context, e enrollment) error {
		if err := veto(ctx, e.id, e.pin); err != nil {
			return ErrDenied
		}
		return storeEnrollment(ctx, db, deployment, epoch, e)
	}, time.Now)
}

func newEnrollmentHandler(root *x509.Certificate, deployment Token, write enrollmentWriter, now func() time.Time) (http.Handler, error) {
	if root == nil || !root.IsCA || root.CheckSignatureFrom(root) != nil || !nonzero(deployment) || write == nil || now == nil {
		return nil, ErrDenied
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	// Serial bounded work per service; SQL uniqueness and bounded slot
	// constraints additionally deny conflicting concurrent inserts.
	slot := make(chan struct{}, 1)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.TLS.DidResume ||
			len(r.TLS.PeerCertificates) != 1 || len(r.TLS.VerifiedChains) == 0 ||
			r.Method != http.MethodPost || r.URL.Path != EnrollmentPath || r.URL.RawQuery != "" || r.URL.ForceQuery ||
			r.Header.Get("Content-Type") != "application/octet-stream" || len(r.Header.Values("Origin")) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.ContentLength != 41 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 41))
		if err != nil || len(body) != 41 || !bytes.Equal(body[:32], deployment[:]) || !deviceid.Valid(string(body[32:])) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		id := string(body[32:])
		leaf := r.TLS.PeerCertificates[0]
		if leaf == nil || leaf.IsCA || !leaf.BasicConstraintsValid || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
			len(leaf.Raw) == 0 || len(leaf.Raw) > 16384 || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "er-"+id+".invalid" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		key, ok := leaf.PublicKey.(ed25519.PublicKey)
		if !ok || len(key) != 32 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		at := now()
		for _, use := range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth} {
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "er-"+id+".invalid", CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{use}}); err != nil {
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
		e := enrollment{id: id, pin: sha256.Sum256(leaf.Raw)}
		copy(e.key[:], key)
		select {
		case slot <- struct{}{}:
			defer func(){ <-slot }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if write(ctx, e) != nil || ctx.Err() != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}), nil
}

func initialEnrollmentMeta(ctx context.Context, tx *sql.Tx, deployment Token, epoch uint64) error {
	var actual, revision uint64
	var quarantine uint8
	// Shared lock orders intake before the administrator's exclusive
	// activation/quarantine lock; intake never has permission to update meta.
	if err := tx.QueryRowContext(ctx, `SELECT epoch,policy_revision,quarantined
		FROM eloneal_authority.session_meta WHERE deployment_id=? FOR SHARE`, deployment[:]).Scan(&actual,&revision,&quarantine);
		err != nil || actual != epoch || revision != 1 || quarantine != 1 {
		return ErrDenied
	}
	return nil
}

func CheckEnrollmentStore(ctx context.Context, db *sql.DB, deployment Token, epoch uint64) error {
	if db == nil || !nonzero(deployment) || epoch == 0 { return ErrDenied }
	conn, err := checkedConnection(ctx, db)
	if err != nil { return ErrDenied }
	defer conn.Close()
	tx, err := conn.BeginTx(ctx,&sql.TxOptions{Isolation:sql.LevelReadCommitted})
	if err != nil { return ErrDenied }
	defer tx.Rollback()
	if initialEnrollmentMeta(ctx, tx, deployment, epoch) != nil { return ErrDenied }
	var n int
	if err := tx.QueryRowContext(ctx,`SELECT COUNT(*) FROM eloneal_authority.session_enrollment_keys WHERE deployment_id=?`,deployment[:]).Scan(&n); err != nil || n > 32 { return ErrDenied }
	if tx.Commit()!=nil || ctx.Err()!=nil { return ErrDenied }
	return nil
}

// Never derives U, history or exclusivity from a certificate. Only an
// exact repeat of an existing X binding can be acknowledged. Key/leaf/ID
// replacement, conflicts, non-X rows, exhausted intake and uncertainty deny.
func storeEnrollment(ctx context.Context, db *sql.DB, deployment Token, epoch uint64, e enrollment) error {
	if !deviceid.Valid(e.id) || e.pin == ([32]byte{}) || e.key == ([32]byte{}) { return ErrDenied }
	conn, err := checkedConnection(ctx, db)
	if err != nil { return ErrDenied }
	defer conn.Close()
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation:sql.LevelReadCommitted})
	if err != nil { return ErrDenied }
	defer tx.Rollback()
	if initialEnrollmentMeta(ctx,tx,deployment,epoch)!=nil { return ErrDenied }
	var installation, pin, key []byte
	var generation uint64
	var state, history, exclusive, slot uint8
	err = tx.QueryRowContext(ctx, `SELECT i.installation_id,i.leaf_sha256,i.generation,i.state,i.history_verified,i.exclusivity_verified,k.tls_public_key,k.slot
		FROM eloneal_authority.session_installations i JOIN eloneal_authority.session_enrollment_keys k
		ON k.installation_id=i.installation_id AND k.deployment_id=i.deployment_id
		WHERE i.deployment_id=? AND i.routing_id=?`, deployment[:], e.id).Scan(&installation,&pin,&generation,&state,&history,&exclusive,&key,&slot)
	if err == nil {
		if len(installation)!=16 || bytes.Equal(installation,make([]byte,16)) || !bytes.Equal(pin,e.pin[:]) ||
			!bytes.Equal(key,e.key[:]) || generation!=1 || state!=0 || history!=0 || exclusive!=0 || slot<1 || slot>32 {
			return ErrDenied
		}
		// Historical exact X receipt only; never refresh eligibility.
		if tx.Commit()!=nil || ctx.Err()!=nil { return ErrDenied }
		return nil
	}
	if err != sql.ErrNoRows { return ErrDenied }
	var count, keys int
	if tx.QueryRowContext(ctx,`SELECT COUNT(*) FROM eloneal_authority.session_installations WHERE deployment_id=?`,deployment[:]).Scan(&count)!=nil ||
		tx.QueryRowContext(ctx,`SELECT COUNT(*) FROM eloneal_authority.session_enrollment_keys WHERE deployment_id=?`,deployment[:]).Scan(&keys)!=nil ||
		count!=keys || count<0 || count>=32 { return ErrDenied }
	var newID [16]byte
	if _,err:=rand.Read(newID[:]);err!=nil || newID==([16]byte{}) { return ErrDenied }
	res,err:=tx.ExecContext(ctx,`INSERT INTO eloneal_authority.session_installations
		(installation_id,deployment_id,routing_id,generation,leaf_sha256,state,history_verified,exclusivity_verified)
		VALUES (?,?,?,1,?,0,0,0)`,newID[:],deployment[:],e.id,e.pin[:])
	if err!=nil { return ErrDenied }
	if n,err:=res.RowsAffected();err!=nil || n!=1 { return ErrDenied }
	res,err=tx.ExecContext(ctx,`INSERT INTO eloneal_authority.session_enrollment_keys
		(installation_id,deployment_id,tls_public_key,slot) VALUES (?,?,?,?)`,newID[:],deployment[:],e.key[:],count+1)
	if err!=nil { return ErrDenied }
	if n,err:=res.RowsAffected();err!=nil || n!=1 { return ErrDenied }
	if ctx.Err()!=nil || tx.Commit()!=nil || ctx.Err()!=nil { return ErrDenied }
	return nil
}
