package sessionauth

import (
	"context"
	"database/sql"
	"strings"
)

// Runtime-visible contract: exact column types, non-nullability, binary
// ASCII identifiers, InnoDB base tables, full unique keys and restrictive
// foreign keys. Deployment must additionally verify the exact reviewed DDL
// including CHECK expressions, absence of triggers and actual grants.
type schemaColumn struct{ name,kind,charset,collation string }
type schemaTable struct{
	columns []schemaColumn
	unique map[string]string
	fk string
}
func bin(name,kind string)schemaColumn{return schemaColumn{name,kind,"",""}}
func id(name string)schemaColumn{return schemaColumn{name,"char(9)","ascii","ascii_bin"}}
var pilotSchema=map[string]schemaTable{
	"session_meta":{
		[]schemaColumn{bin("deployment_id","binary(32)"),bin("epoch","bigint unsigned"),bin("policy_revision","bigint unsigned"),bin("quarantined","tinyint unsigned")},
		map[string]string{"PRIMARY":"deployment_id"},"",
	},
	"session_installations":{
		[]schemaColumn{bin("installation_id","binary(16)"),bin("deployment_id","binary(32)"),id("routing_id"),bin("generation","bigint unsigned"),bin("leaf_sha256","binary(32)"),bin("state","tinyint unsigned"),bin("history_verified","tinyint unsigned"),bin("exclusivity_verified","tinyint unsigned")},
		map[string]string{"PRIMARY":"installation_id","deployment_routing":"deployment_id,routing_id","deployment_leaf":"deployment_id,leaf_sha256"},"session_installation_meta",
	},
	"session_requests":{
		[]schemaColumn{bin("deployment_id","binary(32)"),bin("request_id","binary(32)"),bin("epoch","bigint unsigned"),id("viewer_id"),id("host_id"),bin("viewer_leaf","binary(32)"),bin("host_leaf","binary(32)")},
		map[string]string{"PRIMARY":"deployment_id,request_id"},"session_request_meta",
	},
}
func matchColumns(want []schemaColumn,got []schemaColumn)bool{
	if len(want)!=len(got){return false}
	for i:=range want{if want[i]!=got[i]{return false}}
	return true
}
func checkPilotSchema(ctx context.Context,conn *sql.Conn)error{
	for table,want:=range pilotSchema{
		var engine,typ string
		if conn.QueryRowContext(ctx,`SELECT ENGINE,TABLE_TYPE FROM information_schema.TABLES
			WHERE TABLE_SCHEMA='eloneal_authority' AND TABLE_NAME=?`,table).Scan(&engine,&typ)!=nil||engine!="InnoDB"||typ!="BASE TABLE"{return ErrDenied}
		rs,err:=conn.QueryContext(ctx,`SELECT COLUMN_NAME,COLUMN_TYPE,COALESCE(CHARACTER_SET_NAME,''),COALESCE(COLLATION_NAME,''),IS_NULLABLE,EXTRA
			FROM information_schema.COLUMNS WHERE TABLE_SCHEMA='eloneal_authority' AND TABLE_NAME=? ORDER BY ORDINAL_POSITION`,table)
		if err!=nil{return ErrDenied}
		var got []schemaColumn
		for rs.Next(){
			var c schemaColumn
			var nullable,extra string
			if rs.Scan(&c.name,&c.kind,&c.charset,&c.collation,&nullable,&extra)!=nil||nullable!="NO"||extra!=""||len(got)>=len(want.columns){rs.Close();return ErrDenied}
			got=append(got,c)
		}
		if rs.Err()!=nil||rs.Close()!=nil||!matchColumns(want.columns,got){return ErrDenied}
		rs,err=conn.QueryContext(ctx,`SELECT INDEX_NAME,COLUMN_NAME,SEQ_IN_INDEX,SUB_PART,INDEX_TYPE,IS_VISIBLE
			FROM information_schema.STATISTICS WHERE TABLE_SCHEMA='eloneal_authority' AND TABLE_NAME=? AND NON_UNIQUE=0 ORDER BY INDEX_NAME,SEQ_IN_INDEX`,table)
		if err!=nil{return ErrDenied}
		keys:=map[string][]string{}
		for rs.Next(){
			var name,col,kind,visible string
			var seq int
			var prefix sql.NullInt64
			if rs.Scan(&name,&col,&seq,&prefix,&kind,&visible)!=nil||prefix.Valid||kind!="BTREE"||visible!="YES"||seq!=len(keys[name])+1{rs.Close();return ErrDenied}
			keys[name]=append(keys[name],col)
		}
		if rs.Err()!=nil||rs.Close()!=nil||len(keys)!=len(want.unique){return ErrDenied}
		for name,cols:=range want.unique{if strings.Join(keys[name],",")!=cols{return ErrDenied}}
		if want.fk!=""{
			var col,refSchema,refTable,refCol,updateRule,deleteRule string
			err:=conn.QueryRowContext(ctx,`SELECT k.COLUMN_NAME,k.REFERENCED_TABLE_SCHEMA,k.REFERENCED_TABLE_NAME,k.REFERENCED_COLUMN_NAME,r.UPDATE_RULE,r.DELETE_RULE
				FROM information_schema.KEY_COLUMN_USAGE k JOIN information_schema.REFERENTIAL_CONSTRAINTS r
				ON r.CONSTRAINT_SCHEMA=k.CONSTRAINT_SCHEMA AND r.CONSTRAINT_NAME=k.CONSTRAINT_NAME AND r.TABLE_NAME=k.TABLE_NAME
				WHERE k.TABLE_SCHEMA='eloneal_authority' AND k.TABLE_NAME=? AND k.CONSTRAINT_NAME=? AND k.ORDINAL_POSITION=1`,table,want.fk).
				Scan(&col,&refSchema,&refTable,&refCol,&updateRule,&deleteRule)
			if err!=nil||col!="deployment_id"||refSchema!="eloneal_authority"||refTable!="session_meta"||refCol!="deployment_id"||updateRule!="RESTRICT"||deleteRule!="RESTRICT"{return ErrDenied}
		}
	}
	return nil
}
