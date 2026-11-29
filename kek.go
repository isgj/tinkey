package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/tink-crypto/tink-go-gcpkms/v2/integration/gcpkms"
	"github.com/tink-crypto/tink-go/v2/core/registry"
	"github.com/tink-crypto/tink-go/v2/testing/fakekms"
	"github.com/tink-crypto/tink-go/v2/tink"
	"google.golang.org/api/option"
)

// getKEK returns the AEAD used to encrypt keysets at rest, or nil when no
// master key is configured. A nil AEAD means the keyset is handled in
// cleartext; callers must use insecurecleartextkeyset for reading and writing
// in that case. Passing a non-nil AEAD (even a pass-through one) makes Tink
// take the encrypted keyset path and emit an EncryptedKeyset proto instead of
// a bare Keyset.
func getKEK(masterKeyURI, credentialPath string) (tink.AEAD, error) {
	if masterKeyURI == "" {
		return nil, nil
	}

	kmsClient, err := getKMSClient(masterKeyURI, credentialPath)
	if err != nil {
		return nil, fmt.Errorf("failed to get KMS client for %s: %v", masterKeyURI, err)
	}
	masterAEAD, err := kmsClient.GetAEAD(masterKeyURI)
	if err != nil {
		return nil, fmt.Errorf("failed to get AEAD from KMS for %s: %v", masterKeyURI, err)
	}
	return masterAEAD, nil
}

// getKMSClient initializes and returns a KMS client based on the URI.
func getKMSClient(uri, credPath string) (registry.KMSClient, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	switch {
	case strings.HasPrefix(uri, "gcp-kms://"):
		opts := []option.ClientOption{}
		if credPath != "" {
			opts = append(opts, option.WithCredentialsFile(credPath))
		}

		return gcpkms.NewClientWithOptions(ctx, uri, opts...)
	case strings.HasPrefix(uri, "fake-kms://"): // not documented on purpose
		return fakekms.NewClient(uri)
		// Add logic for other KMS providers (AWS, etc.)
	}

	return nil, fmt.Errorf("unsupported KMS provider for URI: %s", uri)
}
