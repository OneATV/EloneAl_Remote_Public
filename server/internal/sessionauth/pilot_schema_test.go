package sessionauth

import "testing"

func TestPilotSchemaRejectsTruncatedRequestAndNonbinaryID(t *testing.T){
	want:=pilotSchema["session_requests"].columns
	got:=append([]schemaColumn(nil),want...)
	if !matchColumns(want,got){t.Fatal("exact schema rejected")}
	got[1].kind="binary(16)"
	if matchColumns(want,got){t.Fatal("truncated request identity accepted")}
	got=append([]schemaColumn(nil),want...)
	got[3].collation="ascii_general_ci"
	if matchColumns(want,got){t.Fatal("nonbinary ID accepted")}
}
