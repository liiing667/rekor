//
// Copyright 2021 The Sigstore Authors.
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
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/sigstore/rekor/pkg/util"
)

type persistedState map[string]*util.SignedCheckpoint

func Dump(key string, sth *util.SignedCheckpoint) error {
	if sth == nil || sth.Size == 0 {
		return errors.New("do not persist state for empty logs")
	}
	// Enforce stable boundaries on the signed checkpoint before it enters
	// persistent state; a malformed checkpoint must not be reloaded as a
	// trusted anchor after a restart.
	if err := sth.Validate(); err != nil {
		return fmt.Errorf("refusing to persist malformed checkpoint: %w", err)
	}
	rekorDir, err := getRekorDir()
	if err != nil {
		return err
	}
	statePath := filepath.Join(rekorDir, "state.json")

	state := loadStateFile()
	if state == nil {
		state = make(persistedState)
	}
	state[key] = sth

	b, err := json.Marshal(&state)
	if err != nil {
		return err
	}
	return os.WriteFile(statePath, b, 0600)
}

func loadStateFile() persistedState {
	rekorDir, err := getRekorDir()
	if err != nil {
		return nil
	}
	fp := filepath.Join(rekorDir, "state.json")
	b, err := os.ReadFile(filepath.Clean(fp))
	if err != nil {
		return nil
	}
	result := persistedState{}
	if err := json.Unmarshal(b, &result); err != nil {
		return nil
	}
	return result
}

func Load(key string) *util.SignedCheckpoint {
	if state := loadStateFile(); state != nil {
		sth := state[key]
		if sth == nil {
			return nil
		}
		// Never hand a malformed persisted checkpoint to the verifier; treat
		// it as absent so consistency is re-anchored from a verified STH.
		if err := sth.Validate(); err != nil {
			return nil
		}
		return sth
	}
	return nil
}

func getRekorDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	rekorDir := filepath.Join(home, ".rekor")
	if _, err := os.Stat(rekorDir); os.IsNotExist(err) {
		if err := os.MkdirAll(rekorDir, 0750); err != nil {
			return "", err
		}
	}
	return rekorDir, nil
}
