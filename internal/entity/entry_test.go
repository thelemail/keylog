package entity

import (
	"bytes"
	"testing"
)

func TestSubmissionHoldsADirectoryStatementAtItsCap(t *testing.T) {
	at := Submission{Label: "directory:nora@thelemail.test", Record: bytes.Repeat([]byte{'x'}, 16<<10)}
	if err := at.Validate(); err != nil {
		t.Fatalf("a 16 KiB statement: %v", err)
	}
	over := Submission{Label: "directory:nora@thelemail.test", Record: bytes.Repeat([]byte{'x'}, 16<<10+1)}
	if over.Validate() == nil {
		t.Fatal("a record over the statement cap was accepted")
	}
}
