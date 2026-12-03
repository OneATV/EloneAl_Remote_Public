package sessionauth

import (
	"context"
	"database/sql"
	"errors"
	"sync/atomic"
	"strings"

	"github.com/go-sql-driver/mysql"
)

// SQLPolicy is an authority-owned, read-only policy adapter candidate.
// Neither the relay schema nor certificate registration is its source.
// It deliberately has no eligibility creation, recovery or mutation API.
type SQLPolicy struct {
	db *sql.DB
	deployment Token
	epoch uint64
	blocked atomic.Bool
	attended bool
}

// expectedEpoch comes from a trusted, independently administered startup
// continuity check, not from the restored database. This constructor is
// NOT an implementation of that recovery check.
func NewSQLPolicy(db *sql.DB, deployment Token, expectedEpoch uint64) (*SQLPolicy, error) {
	if db == nil || !nonzero(deployment) || expectedEpoch == 0 {
		return nil, ErrDenied
	}
	return &SQLPolicy{db: db, deployment: deployment, epoch: expectedEpoch}, nil
}

// NewClosedPilotPolicy is a candidate constructor for the separately
// reviewed closed cohort only. Ordinary runtime does not invoke it.
// The permit is consumed before construction, and the actual SQL policy
// still verifies independent current installation bindings on every call.
func NewClosedPilotPolicy(db *sql.DB, deployment Token, epoch uint64, gate *PilotStartupGate, limit int, certificateVeto func(context.Context,Context) error) (*Authorizer, error) {
	if certificateVeto==nil {return nil,ErrDenied}
	if !gate.take(deployment,epoch) {
		return nil,ErrDenied
	}
	p,err:=NewSQLPolicy(db,deployment,epoch)
	if err!=nil {return nil,err}
	a,err:=NewDurable(p.Current,p.Claim,limit)
	if err!=nil{return nil,err}
	a.finalize=func(ctx context.Context,c Context,expected PolicyStamp,observe func()error)error{
		return p.finalObservation(ctx,c,expected,certificateVeto,observe)
	}
	return a,nil
}

// CheckClosedPilotStore validates the exact deployment/epoch and required
// tables before consuming a startup permit. This is not continuity proof
// or verification of database grants.
// Verify session settings on the actual connection before every operation.
// BeginTx then explicitly selects the isolation level; no implicit
// transaction or pool-wide assumption is used.
func checkedConnection(ctx context.Context, db *sql.DB)(*sql.Conn,error){
	conn,err:=db.Conn(ctx)
	if err!=nil{return nil,ErrDenied}
	var auto,readOnly,flush uint8
	var isolation,mode string
	err=conn.QueryRowContext(ctx,"SELECT @@session.autocommit,@@session.transaction_isolation,@@session.transaction_read_only,@@global.innodb_flush_log_at_trx_commit,@@session.sql_mode").Scan(&auto,&isolation,&readOnly,&flush,&mode)
	if err!=nil || auto!=1 || readOnly!=0 || flush!=1 || (isolation!="READ-COMMITTED" && isolation!="REPEATABLE-READ") ||
		(!strings.Contains(","+mode+",",",STRICT_ALL_TABLES,") && !strings.Contains(","+mode+",",",STRICT_TRANS_TABLES,")){
		conn.Close()
		return nil,ErrDenied
	}
	return conn,nil
}

func CheckClosedPilotStore(ctx context.Context, db *sql.DB, deployment Token, epoch uint64) error {
	if db==nil || !nonzero(deployment) || epoch==0 || ctx.Err()!=nil {return ErrDenied}
	conn,err:=checkedConnection(ctx,db)
	if err!=nil{return ErrDenied}
	defer conn.Close()
	var actual,revision uint64
	var quarantined uint8
	if err:=conn.QueryRowContext(ctx,`SELECT epoch,policy_revision,quarantined
		FROM eloneal_authority.session_meta WHERE deployment_id=?`,deployment[:]).
		Scan(&actual,&revision,&quarantined);err!=nil || actual!=epoch || revision==0 || quarantined!=0 {return ErrDenied}
	rows,err:=conn.QueryContext(ctx,currentPolicySQL,deployment[:],epoch,"000000000","000000001")
	if err!=nil{return ErrDenied}
	bad:=rows.Next() || rows.Err()!=nil
	if rows.Close()!=nil || bad {return ErrDenied}
	if err:=checkPilotSchema(ctx,conn);err!=nil{return ErrDenied}
	// EXPLAIN INSERT requires INSERT privileges and checks the statement
	// against the actual schema without executing it. No synthetic claim.
	var dummy Token
	dummy[0]=1
	rows,err=conn.QueryContext(ctx,"EXPLAIN "+claimSQL,deployment[:],dummy[:],epoch,"123456789","987654321",dummy[:],dummy[:])
	if err!=nil{return ErrDenied}
	if err:=rows.Close();err!=nil||ctx.Err()!=nil{return ErrDenied}
	return nil
}

// Quarantine is irrevocable for the lifetime of this instance. An external
// recovery/startup gate must persist uncertainty across process restarts.
func (p *SQLPolicy) Quarantine() {
	if p != nil {
		p.blocked.Store(true)
	}
}

type policyRow struct {
	epoch, revision, generation uint64
	id string
	installation, pin []byte
	state, history, exclusive uint8
}

func validatePolicyRows(c Context, epoch uint64, rows []policyRow) (PolicyStamp, error) {
	if !valid(c) || epoch == 0 || len(rows) != 2 {
		return PolicyStamp{}, ErrDenied
	}
	var v, h *policyRow
	for i := range rows {
		r := &rows[i]
		if r.epoch != epoch || r.revision == 0 || r.generation == 0 ||
			r.state != 1 || r.history != 1 || r.exclusive != 1 ||
			len(r.installation) != 16 || len(r.pin) != 32 {
			return PolicyStamp{}, ErrDenied
		}
		var installation [16]byte
		copy(installation[:],r.installation)
		if installation == [16]byte{} {
			return PolicyStamp{}, ErrDenied
		}
		var pin Token
		copy(pin[:], r.pin)
		switch {
		case r.id == c.Viewer.ID && pin == c.Viewer.Leaf && v == nil:
			v = r
		case r.id == c.Host.ID && pin == c.Host.Leaf && h == nil:
			h = r
		default:
			return PolicyStamp{}, ErrDenied
		}
	}
	if v == nil || h == nil || v.revision != h.revision ||
		string(v.installation) == string(h.installation) {
		return PolicyStamp{}, ErrDenied
	}
	return PolicyStamp{Epoch:epoch, Policy:v.revision, ViewerGeneration:v.generation, HostGeneration:h.generation},nil
}

// A single SQL statement reads both current bindings and policy metadata
// from one InnoDB consistent snapshot. No cross-schema routing join.
// Eligibility flags may be established only by the separately reviewed
// closed-pilot administrator transaction; routing has no writer access.
const currentPolicySQL = `SELECT m.epoch,m.policy_revision,i.generation,i.routing_id,
	i.installation_id,i.leaf_sha256,i.state,i.history_verified,i.exclusivity_verified
	FROM eloneal_authority.session_meta m
	JOIN eloneal_authority.session_installations i ON i.deployment_id=m.deployment_id
	WHERE m.deployment_id=? AND m.epoch=? AND m.quarantined=0
	AND i.routing_id IN (?,?)`

func (p *SQLPolicy) Current(ctx context.Context, c Context) (PolicyStamp, error) {
	if p == nil || p.db == nil || p.blocked.Load() || !valid(c) || c.Deployment != p.deployment || ctx.Err()!=nil {
		return PolicyStamp{}, ErrDenied
	}
	conn,err:=checkedConnection(ctx,p.db)
	if err!=nil {p.Quarantine();return PolicyStamp{},ErrDenied}
	defer conn.Close()
	tx,err:=conn.BeginTx(ctx,&sql.TxOptions{Isolation:sql.LevelReadCommitted,ReadOnly:true})
	if err!=nil {return PolicyStamp{},ErrDenied}
	defer tx.Rollback()
	stamp,err:=p.readCurrent(ctx,tx,c)
	if err!=nil || ctx.Err()!=nil || p.blocked.Load(){return PolicyStamp{},ErrDenied}
	if tx.Commit()!=nil || ctx.Err()!=nil || p.blocked.Load(){return PolicyStamp{},ErrDenied}
	return stamp,nil
}

func readPolicy(ctx context.Context,tx *sql.Tx,c Context,epoch uint64)(PolicyStamp,error){
	rs,err:=tx.QueryContext(ctx,currentPolicySQL,c.Deployment[:],epoch,c.Viewer.ID,c.Host.ID)
	if err!=nil{return PolicyStamp{},ErrDenied}
	defer rs.Close()
	rows:=make([]policyRow,0,2)
	for rs.Next(){
		if len(rows)==2{return PolicyStamp{},ErrDenied}
		var r policyRow
		if rs.Scan(&r.epoch,&r.revision,&r.generation,&r.id,&r.installation,&r.pin,&r.state,&r.history,&r.exclusive)!=nil{return PolicyStamp{},ErrDenied}
		rows=append(rows,r)
	}
	if rs.Err()!=nil||rs.Close()!=nil||ctx.Err()!=nil{return PolicyStamp{},ErrDenied}
	return validatePolicyRows(c,epoch,rows)
}

// Final ordering: admin locks meta FOR UPDATE; this transaction locks the
// same exact row FOR SHARE, rechecks current policy, performs the fresh
// certificate veto and records the observation before releasing the lock.
// Claim has already committed in a separate transaction, avoiding lock
// upgrade or nested FK insertion. A response may arrive after quarantine,
// but its observation was ordered before it and keeps its bounded expiry.
func (p *SQLPolicy) finalObservation(ctx context.Context,c Context,expected PolicyStamp,veto func(context.Context,Context)error,observe func()error)error{
	if p==nil||p.blocked.Load()||!valid(c)||c.Deployment!=p.deployment||ctx.Err()!=nil{return ErrDenied}
	conn,err:=checkedConnection(ctx,p.db)
	if err!=nil{p.Quarantine();return ErrDenied}
	defer conn.Close()
	tx,err:=conn.BeginTx(ctx,&sql.TxOptions{Isolation:sql.LevelReadCommitted})
	if err!=nil{return ErrDenied}
	defer tx.Rollback()
	var epoch,revision uint64
	var q uint8
	if tx.QueryRowContext(ctx,`SELECT epoch,policy_revision,quarantined FROM eloneal_authority.session_meta WHERE deployment_id=? FOR SHARE`,c.Deployment[:]).Scan(&epoch,&revision,&q)!=nil ||
		epoch!=p.epoch||revision!=expected.Policy||q!=0{return ErrDenied}
	s,err:=p.readCurrent(ctx,tx,c)
	if err!=nil||s!=expected||veto(ctx,c)!=nil||ctx.Err()!=nil||p.blocked.Load(){return ErrDenied}
	if observe()!=nil{return ErrDenied}
	if tx.Commit()!=nil||ctx.Err()!=nil{p.Quarantine();return ErrDenied}
	if p.blocked.Load(){return ErrDenied}
	return nil
}

// Reserve the complete request ID with an append-only unique key. Do not
// retry, upsert, truncate or delete historical claims. Even a write whose
// acknowledgement was lost must never be treated as permission to retry.
const claimSQL = `INSERT INTO eloneal_authority.session_requests
	(deployment_id,request_id,epoch,viewer_id,host_id,viewer_leaf,host_leaf)
	VALUES (?,?,?,?,?,?,?)`

func (p *SQLPolicy) Claim(ctx context.Context, c Context) error {
	if p==nil || p.db==nil || p.blocked.Load() || !valid(c) || c.Deployment!=p.deployment || ctx.Err()!=nil {
		return ErrDenied
	}
	conn,err:=checkedConnection(ctx,p.db)
	if err!=nil {p.Quarantine();return ErrDenied}
	defer conn.Close()
	tx,err:=conn.BeginTx(ctx,&sql.TxOptions{Isolation:sql.LevelReadCommitted})
	if err!=nil {p.Quarantine();return ErrDenied}
	defer tx.Rollback()
	r,err := tx.ExecContext(ctx,claimSQL,c.Deployment[:],c.Request[:],p.epoch,c.Viewer.ID,c.Host.ID,c.Viewer.Leaf[:],c.Host.Leaf[:])
	if err!=nil {
		// MySQL duplicate-key is a definite denial for this immutable
		// request identity; all other errors may be ambiguous.
		var duplicate *mysql.MySQLError
		if errors.As(err,&duplicate) && duplicate.Number==1062 {
			return ErrDenied
		}
		p.Quarantine()
		return ErrDenied
	}
	n,err := r.RowsAffected()
	if err!=nil || n!=1 || ctx.Err()!=nil {
		p.Quarantine()
		return ErrDenied
	}
	// RowsAffected is not a durable acknowledgement. Only an explicit
	// successful COMMIT can consume the request ID for positive admission.
	if err:=tx.Commit();err!=nil || ctx.Err()!=nil {
		p.Quarantine()
		return ErrDenied
	}
	if p.blocked.Load() {return ErrDenied}
	return nil
}

// NewAttendedPolicy implements self-enrolled, attended sessions, not a
// promotion of a registration to the closed-pilot U/custody state.
// Current authority-issued endpoint certificates, mTLS, durable request
// claims and explicit endpoint consent remain separate prerequisites.
// Existing non-U authority records and deployment quarantine remain denied.
func NewAttendedPolicy(db *sql.DB,deployment Token,epoch uint64,limit int,
    certificateVeto func(context.Context,Context)error)(*Authorizer,error){
    if certificateVeto==nil{return nil,ErrDenied}
    p,err:=NewSQLPolicy(db,deployment,epoch)
    if err!=nil{return nil,err}
    p.attended=true
    a,err:=NewDurable(func(ctx context.Context,c Context)(PolicyStamp,error){
        stamp,err:=p.Current(ctx,c)
        if err!=nil || certificateVeto(ctx,c)!=nil || ctx.Err()!=nil{return PolicyStamp{},ErrDenied}
        return stamp,nil
    },p.Claim,limit)
    if err!=nil{return nil,err}
    // An attended Operator may concurrently manage up to five distinct Hosts.
    // The closed pilot intentionally retains its original exclusivity.
    a.multiViewer=true
    a.finalize=func(ctx context.Context,c Context,expected PolicyStamp,observe func()error)error{
        return p.finalObservation(ctx,c,expected,certificateVeto,observe)
    }
    return a,nil
}

func (p *SQLPolicy) readCurrent(ctx context.Context,tx *sql.Tx,c Context)(PolicyStamp,error){
    if !p.attended{return readPolicy(ctx,tx,c,p.epoch)}
    var epoch,revision uint64
    var quarantined uint8
    if tx.QueryRowContext(ctx,`SELECT epoch,policy_revision,quarantined
        FROM eloneal_authority.session_meta WHERE deployment_id=?`,c.Deployment[:]).
        Scan(&epoch,&revision,&quarantined)!=nil || epoch!=p.epoch || revision==0 || quarantined!=0{
        return PolicyStamp{},ErrDenied
    }
    // Do not fabricate historical verification flags. Existing explicit
    // deny/uncertain installation states take precedence over enrollment.
    stamp:=PolicyStamp{Epoch:epoch,Policy:revision,ViewerGeneration:1,HostGeneration:1}
    rows,err:=tx.QueryContext(ctx,`SELECT routing_id,generation,state FROM eloneal_authority.session_installations
        WHERE deployment_id=? AND routing_id IN (?,?)`,c.Deployment[:],c.Viewer.ID,c.Host.ID)
    if err!=nil{return PolicyStamp{},ErrDenied}
    defer rows.Close()
    seen:=map[string]bool{}
    for rows.Next(){
        var id string;var generation uint64;var state uint8
        if rows.Scan(&id,&generation,&state)!=nil || generation==0 || state!=1 || seen[id]{return PolicyStamp{},ErrDenied}
        seen[id]=true
        switch id{
        case c.Viewer.ID:stamp.ViewerGeneration=generation
        case c.Host.ID:stamp.HostGeneration=generation
        default:return PolicyStamp{},ErrDenied
        }
    }
    if rows.Err()!=nil || rows.Close()!=nil || ctx.Err()!=nil{return PolicyStamp{},ErrDenied}
    return stamp,nil
}
