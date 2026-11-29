package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tink-crypto/tink-go/v2/insecurecleartextkeyset"
	"github.com/tink-crypto/tink-go/v2/keyset"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
	"google.golang.org/protobuf/proto"
)

// TestCleartextOutputIsBareKeyset pins the fix for the wrong on-disk shape:
// without a master key tinkey must emit a bare Keyset, not an EncryptedKeyset
// wrapping the serialized keyset. Standard Tink cleartext readers must be able
// to import the result in both formats.
func TestCleartextOutputIsBareKeyset(t *testing.T) {
	for _, format := range []string{"json", "binary"} {
		t.Run(format, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "keyset."+format)
			opts := &cliOpts{
				out:          file,
				outFormat:    format,
				keyTemplate:  "AES128_GCM",
				masterKeyURI: "", // cleartext
			}
			wantNoError(t, createKeyset(opts))

			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatalf("os.ReadFile() error: %v", err)
			}

			switch format {
			case "json":
				var obj map[string]json.RawMessage
				if err := json.Unmarshal(data, &obj); err != nil {
					t.Fatalf("json.Unmarshal() error: %v\n%s", err, data)
				}
				if _, ok := obj["key"]; !ok {
					t.Errorf("cleartext JSON has no bare \"key\" field:\n%s", data)
				}
				for _, wrapped := range []string{"encryptedKeyset", "keysetInfo"} {
					if _, ok := obj[wrapped]; ok {
						t.Errorf("cleartext JSON unexpectedly has %q field:\n%s", wrapped, data)
					}
				}

				// A standard Tink cleartext JSON reader can import it.
				kh, err := insecurecleartextkeyset.Read(keyset.NewJSONReader(bytes.NewReader(data)))
				wantNoError(t, err)
				if kh.Len() != 1 {
					t.Errorf("imported keyset has %d keys, want 1", kh.Len())
				}
			case "binary":
				var ks tinkpb.Keyset
				if err := proto.Unmarshal(data, &ks); err != nil {
					t.Fatalf("proto.Unmarshal() as bare Keyset error: %v", err)
				}
				if len(ks.Key) == 0 {
					t.Fatalf("bare Keyset has no key data; output looks like an EncryptedKeyset")
				}

				// A standard Tink cleartext binary reader can import it.
				kh, err := insecurecleartextkeyset.Read(keyset.NewBinaryReader(bytes.NewReader(data)))
				wantNoError(t, err)
				if kh.Len() != 1 {
					t.Errorf("imported keyset has %d keys, want 1", kh.Len())
				}
			}
		})
	}
}

func captureStderr(t *testing.T, run func()) string {
	t.Helper()

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe() error: %v", err)
	}
	orig := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = orig }()

	run()
	if err := w.Close(); err != nil {
		t.Fatalf("closing stderr pipe writer: %v", err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("reading stderr pipe: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("closing stderr pipe reader: %v", err)
	}
	return string(out)
}

func TestCleartextWriteWarnsOnStderr(t *testing.T) {
	kh, err := keyset.NewHandle(supportedTemplates["AES128_GCM"]())
	wantNoError(t, err)

	dir := t.TempDir()
	out := filepath.Join(dir, "keyset.json")
	stderr := captureStderr(t, func() {
		wantNoError(t, writeKeyHandle(&cliOpts{out: out, outFormat: "json"}, kh, nil))
	})

	if !strings.Contains(stderr, "warning") || !strings.Contains(stderr, "cleartext") {
		t.Errorf("stderr = %q, want a warning about cleartext output", stderr)
	}
}

func TestEncryptedWriteDoesNotWarn(t *testing.T) {
	kh, err := keyset.NewHandle(supportedTemplates["AES128_GCM"]())
	wantNoError(t, err)
	_, aead := newFakeMasterKey(t)

	dir := t.TempDir()
	out := filepath.Join(dir, "keyset.json")
	stderr := captureStderr(t, func() {
		wantNoError(t, writeKeyHandle(&cliOpts{out: out, outFormat: "json"}, kh, aead))
	})

	if strings.Contains(stderr, "cleartext") {
		t.Errorf("stderr = %q, want no cleartext warning when a master key is used", stderr)
	}
}
