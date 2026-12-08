package kms

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"errors"

	"github.com/aws/aws-sdk-go-v2/aws"
	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// AWSAPI is the subset of the AWS KMS client FlowPilot uses (mockable).
type AWSAPI interface {
	Encrypt(ctx context.Context, in *awskms.EncryptInput, opts ...func(*awskms.Options)) (*awskms.EncryptOutput, error)
	Decrypt(ctx context.Context, in *awskms.DecryptInput, opts ...func(*awskms.Options)) (*awskms.DecryptOutput, error)
	Sign(ctx context.Context, in *awskms.SignInput, opts ...func(*awskms.Options)) (*awskms.SignOutput, error)
	GetPublicKey(ctx context.Context, in *awskms.GetPublicKeyInput, opts ...func(*awskms.Options)) (*awskms.GetPublicKeyOutput, error)
}

// aadContext carries the envelope AAD as the KMS encryption context, which
// KMS authenticates (and records in CloudTrail; it contains no secrets).
func aadContext(aad []byte) map[string]string {
	return map[string]string{"flowpilot-aad": base64.StdEncoding.EncodeToString(aad)}
}

// AWSKEK wraps DEKs with a symmetric KMS key (ENCRYPT_DECRYPT).
type AWSKEK struct {
	API   AWSAPI
	KeyID string // key id, ARN or alias/...
}

func (k *AWSKEK) ID() string { return AWSKMS + ":" + k.KeyID }

func (k *AWSKEK) Wrap(ctx context.Context, dek, aad []byte) ([]byte, error) {
	out, err := k.API.Encrypt(ctx, &awskms.EncryptInput{KeyId: aws.String(k.KeyID), Plaintext: dek, EncryptionContext: aadContext(aad)})
	if err != nil {
		return nil, errors.New("aws kms encrypt failed")
	}
	return out.CiphertextBlob, nil
}

func (k *AWSKEK) Unwrap(ctx context.Context, wrapped, aad []byte) ([]byte, error) {
	out, err := k.API.Decrypt(ctx, &awskms.DecryptInput{KeyId: aws.String(k.KeyID), CiphertextBlob: wrapped, EncryptionContext: aadContext(aad)})
	if err != nil {
		return nil, errors.New("decryption failed")
	}
	return out.Plaintext, nil
}

// AWSSigner signs with an ECC_NIST_EDWARDS25519 key (ED25519_SHA_512, RAW).
// FlowPilot signs short digest-based messages, well under KMS's 4096-byte limit.
type AWSSigner struct {
	API   AWSAPI
	Key   string
	pub   ed25519.PublicKey
	extra map[string]ed25519.PublicKey
}

// NewAWSSigner fetches and checks the public key.
func NewAWSSigner(ctx context.Context, api AWSAPI, key string, extra map[string]ed25519.PublicKey) (*AWSSigner, error) {
	out, err := api.GetPublicKey(ctx, &awskms.GetPublicKeyInput{KeyId: aws.String(key)})
	if err != nil {
		return nil, errors.New("aws kms GetPublicKey failed")
	}
	if out.KeySpec != types.KeySpecEccNistEdwards25519 {
		return nil, errors.New("aws kms signing key must be ECC_NIST_EDWARDS25519")
	}
	pk, err := x509.ParsePKIXPublicKey(out.PublicKey)
	if err != nil {
		return nil, errors.New("aws kms public key: cannot parse")
	}
	pub, ok := pk.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("aws kms public key is not Ed25519")
	}
	return &AWSSigner{API: api, Key: key, pub: pub, extra: extra}, nil
}

func (s *AWSSigner) KeyID() string             { return AWSKMS + ":" + s.Key }
func (s *AWSSigner) Public() ed25519.PublicKey { return s.pub }
func (s *AWSSigner) Trusted() map[string]ed25519.PublicKey {
	out := map[string]ed25519.PublicKey{s.KeyID(): s.pub}
	for k, v := range s.extra {
		out[k] = v
	}
	return out
}

func (s *AWSSigner) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	if len(msg) > 4096 {
		return nil, errors.New("aws kms sign: message too long (sign a digest)")
	}
	out, err := s.API.Sign(ctx, &awskms.SignInput{KeyId: aws.String(s.Key), Message: msg, MessageType: types.MessageTypeRaw,
		SigningAlgorithm: types.SigningAlgorithmSpecEd25519Sha512})
	if err != nil {
		return nil, errors.New("aws kms sign failed")
	}
	if len(out.Signature) != ed25519.SignatureSize || !ed25519.Verify(s.pub, msg, out.Signature) {
		return nil, errors.New("aws kms sign: signature does not verify")
	}
	return out.Signature, nil
}
