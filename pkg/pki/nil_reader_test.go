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

package pki

import "testing"

// A missing reader is malformed input, not a reason to panic. Every PKI
// implementation must report an error so callers (including request workers
// and fuzz workers) can return a validation failure.
func TestArtifactFactoryNilReaderIsRejected(t *testing.T) {
	for _, format := range SupportedFormats() {
		af, err := NewArtifactFactory(Format(format))
		if err != nil {
			t.Fatalf("creating artifact factory for %q: %v", format, err)
		}

		t.Run(string(format)+"/signature", func(t *testing.T) {
			assertNilReaderError(t, func() error {
				_, err := af.NewSignature(nil)
				return err
			})
		})
		t.Run(string(format)+"/public-key", func(t *testing.T) {
			assertNilReaderError(t, func() error {
				_, err := af.NewPublicKey(nil)
				return err
			})
		})
	}
}

func assertNilReaderError(t *testing.T, fn func() error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("nil reader caused a panic: %v", r)
		}
	}()
	if err := fn(); err == nil {
		t.Fatal("nil reader should return an error")
	}
}
