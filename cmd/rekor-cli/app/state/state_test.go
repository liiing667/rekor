//
// Copyright 2026 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package state

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sigstore/rekor/pkg/util"
)

const validSignedCheckpoint = "Banana Checkpoint v1\n9944\ndGhlIHZpZXcgZnJvbSB0aGUgdHJlZSB0b3BzIGlzIGdyZWF0IQ==\n\n\u2014 name pOhM+S/mYjEYtQsOF4lL8o/dR+nbjoz5Cvg/n486KIismpVq0s4wxBaakmryI7zThjWAqRUyECPL3WSEcVDEBQ==\n"

func mustParseCheckpoint(t *testing.T, text string) *util.SignedCheckpoint {
	t.Helper()
	sc := &util.SignedCheckpoint{}
	if err := sc.UnmarshalText([]byte(text)); err != nil {
		t.Fatalf("failed to unmarshal signed checkpoint: %v", err)
	}
	return sc
}

func TestDumpAndLoadRoundTrip(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	sth := mustParseCheckpoint(t, validSignedCheckpoint)
	if err := Dump("test", sth); err != nil {
		t.Fatalf("Dump() failed for valid checkpoint: %v", err)
	}
	loaded := Load("test")
	if loaded == nil {
		t.Fatal("Load() returned nil for a valid persisted checkpoint")
	}
	if loaded.Size != sth.Size || loaded.Origin != sth.Origin || len(loaded.Signatures) != 1 {
		t.Fatalf("Load() returned unexpected checkpoint: %+v", loaded)
	}
}

func TestDumpRejectsMalformedCheckpoint(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	// A checkpoint with no signatures must never enter persistent state.
	unsigned := &util.SignedCheckpoint{
		Checkpoint: util.Checkpoint{
			Origin: "Banana Checkpoint v1",
			Size:   9944,
			Hash:   []byte("the view from the tree tops is great!"),
		},
	}
	if err := Dump("test", unsigned); err == nil {
		t.Fatal("Dump() succeeded for a checkpoint with no signatures")
	}
	if got := Load("test"); got != nil {
		t.Fatalf("Load() returned %v for a checkpoint that should never have been persisted", got)
	}

	// A struct whose fields disagree with its signed note text is malformed.
	tampered := mustParseCheckpoint(t, validSignedCheckpoint)
	tampered.Size++
	if err := Dump("test", tampered); err == nil {
		t.Fatal("Dump() succeeded for a checkpoint whose fields disagree with its note")
	}
}

func TestLoadIgnoresMalformedPersistedState(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	// Simulate a tampered state file: the checkpoint carries a signature whose
	// name contains a tab, which the strict parser rejects.
	rekorDir := filepath.Join(home, ".rekor")
	if err := os.MkdirAll(rekorDir, 0750); err != nil {
		t.Fatal(err)
	}
	tampered := `{"test":{"Origin":"Banana Checkpoint v1","Size":9944,` +
		`"Hash":"dGhlIHZpZXcgZnJvbSB0aGUgdHJlZSB0b3BzIGlzIGdyZWF0IQ==","OtherContent":null,` +
		`"Note":"Banana Checkpoint v1\n9944\ndGhlIHZpZXcgZnJvbSB0aGUgdHJlZSB0b3BzIGlzIGdyZWF0IQ==\n",` +
		`"Signatures":[{"name":"na\tme","hash":1,"base64":"c2ln"}]}}`
	if err := os.WriteFile(filepath.Join(rekorDir, "state.json"), []byte(tampered), 0600); err != nil {
		t.Fatal(err)
	}
	if got := Load("test"); got != nil {
		t.Fatalf("Load() returned malformed persisted checkpoint: %+v", got)
	}
}
