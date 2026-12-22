package pgcrypto

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"proofgrid/internal/types"
)

// CanonicalRecordBytes serializes the immutable fields of an event record
// deterministically so the gateway and offline verifier compute identical leaf hashes.
// Including Idx binds every event to its global log position.
func CanonicalRecordBytes(idx uint64, body, sig string, rxUnix int64) []byte {
	total := 8 + 4 + len(body) + 4 + len(sig) + 8
	buf := make([]byte, total)
	off := 0
	binary.BigEndian.PutUint64(buf[off:], idx)
	off += 8
	binary.BigEndian.PutUint32(buf[off:], uint32(len(body)))
	off += 4
	copy(buf[off:], body)
	off += len(body)
	binary.BigEndian.PutUint32(buf[off:], uint32(len(sig)))
	off += 4
	copy(buf[off:], sig)
	off += len(sig)
	binary.BigEndian.PutUint64(buf[off:], uint64(rxUnix))
	return buf
}

// ComputeLeafHash returns SHA-256(0x00 || CanonicalRecordBytes) per RFC 6962.
func ComputeLeafHash(idx uint64, body, sig string, rxUnix int64) []byte {
	rec := CanonicalRecordBytes(idx, body, sig, rxUnix)
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(rec)
	return h.Sum(nil)
}

// ComputeLeafHashHex returns hex-encoded RFC 6962 leaf hash.
func ComputeLeafHashHex(idx uint64, body, sig string, rxUnix int64) string {
	return hex.EncodeToString(ComputeLeafHash(idx, body, sig, rxUnix))
}

// GenerateECDSAP256 generates an ECDSA P-256 keypair encoded as PKCS8 PEM (priv) and SPKI base64 (pub).
func GenerateECDSAP256() (pubB64, privPEM string, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return "", "", err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	pubB64 = base64.StdEncoding.EncodeToString(pubDER)
	privPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}))
	return pubB64, privPEM, nil
}

// ParseECDSAPrivateKey parses PKCS8 or SEC1 PEM (or raw base64 PKCS8 DER).
func ParseECDSAPrivateKey(raw string) (*ecdsa.PrivateKey, error) {
	raw = strings.TrimSpace(raw)
	var der []byte
	if block, _ := pem.Decode([]byte(raw)); block != nil {
		der = block.Bytes
	} else {
		var err error
		der, err = base64.StdEncoding.DecodeString(raw)
		if err != nil {
			return nil, fmt.Errorf("decode ecdsa private key: %w", err)
		}
	}
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		ec, ok := k.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("pkcs8 key is not ECDSA")
		}
		return ec, nil
	}
	if ec, err := x509.ParseECPrivateKey(der); err == nil {
		return ec, nil
	}
	return nil, errors.New("unsupported ECDSA private key format")
}

// ParseECDSAPublicKey parses PEM or base64 SPKI DER into *ecdsa.PublicKey.
func ParseECDSAPublicKey(raw string) (*ecdsa.PublicKey, error) {
	raw = strings.TrimSpace(raw)
	var der []byte
	if block, _ := pem.Decode([]byte(raw)); block != nil {
		der = block.Bytes
	} else {
		var err error
		der, err = base64.StdEncoding.DecodeString(raw)
		if err != nil {
			return nil, fmt.Errorf("decode ecdsa public key: %w", err)
		}
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse spki public key: %w", err)
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("public key is not ECDSA")
	}
	return ec, nil
}

// SignEventECDSA signs SHA-256(body) using ASN.1 DER ECDSA P-256 and returns base64.
func SignEventECDSA(priv *ecdsa.PrivateKey, body string) (string, error) {
	digest := sha256.Sum256([]byte(body))
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifyEventECDSA verifies a base64 ASN.1 DER signature over SHA-256(body).
func VerifyEventECDSA(pub *ecdsa.PublicKey, body, sigB64 string) bool {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil {
		return false
	}
	digest := sha256.Sum256([]byte(body))
	return ecdsa.VerifyASN1(pub, digest[:], sig)
}

// GenerateHMACSecret returns a random 32-byte base64-encoded secret.
func GenerateHMACSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// SignEventHMAC signs SHA-256(body) using HMAC-SHA256 with the base64-decoded secret.
func SignEventHMAC(secretB64, body string) (string, error) {
	sec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(secretB64))
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(body))
	mac := hmac.New(sha256.New, sec)
	mac.Write(digest[:])
	return base64.StdEncoding.EncodeToString(mac.Sum(nil)), nil
}

// VerifyEventHMAC verifies a base64 HMAC-SHA256 signature over SHA-256(body).
func VerifyEventHMAC(secretB64, body, sigB64 string) bool {
	sec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(secretB64))
	if err != nil {
		return false
	}
	got, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil {
		return false
	}
	digest := sha256.Sum256([]byte(body))
	mac := hmac.New(sha256.New, sec)
	mac.Write(digest[:])
	expected := mac.Sum(nil)
	return hmac.Equal(got, expected)
}

// GenerateEd25519 generates an Ed25519 keypair (base64 raw public + PKCS8 PEM private).
func GenerateEd25519() (pubB64, privPEM string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	pubB64 = base64.StdEncoding.EncodeToString(pub)
	privPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}))
	return pubB64, privPEM, nil
}

// ParseEd25519PrivateKey parses a PKCS8 PEM or base64 raw 64-byte Ed25519 private key.
func ParseEd25519PrivateKey(raw string) (ed25519.PrivateKey, error) {
	raw = strings.TrimSpace(raw)
	if block, _ := pem.Decode([]byte(raw)); block != nil {
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		ed, ok := k.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("pkcs8 key is not Ed25519")
		}
		return ed, nil
	}
	b, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, err
	}
	if len(b) == ed25519.PrivateKeySize {
		return ed25519.PrivateKey(b), nil
	}
	if k, err := x509.ParsePKCS8PrivateKey(b); err == nil {
		if ed, ok := k.(ed25519.PrivateKey); ok {
			return ed, nil
		}
	}
	return nil, errors.New("invalid Ed25519 private key")
}

// ParseEd25519PublicKey parses base64 raw 32-byte or SPKI PEM/DER Ed25519 public key.
func ParseEd25519PublicKey(raw string) (ed25519.PublicKey, error) {
	raw = strings.TrimSpace(raw)
	var b []byte
	if block, _ := pem.Decode([]byte(raw)); block != nil {
		b = block.Bytes
	} else {
		var err error
		b, err = base64.StdEncoding.DecodeString(raw)
		if err != nil {
			return nil, err
		}
	}
	if len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	k, err := x509.ParsePKIXPublicKey(b)
	if err != nil {
		return nil, err
	}
	ed, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("public key is not Ed25519")
	}
	return ed, nil
}

// CheckpointSignMessage returns the canonical bytes signed for a checkpoint.
func CheckpointSignMessage(size uint64, rootHex string, tUnix int64) []byte {
	return []byte(fmt.Sprintf("proofgrid-ckpt-v1\n%d\n%s\n%d", size, strings.ToLower(rootHex), tUnix))
}

// SignCheckpointEd25519 signs a checkpoint with the gateway Ed25519 private key.
func SignCheckpointEd25519(priv ed25519.PrivateKey, size uint64, rootHex string, tUnix int64) string {
	msg := CheckpointSignMessage(size, rootHex, tUnix)
	sig := ed25519.Sign(priv, msg)
	return base64.StdEncoding.EncodeToString(sig)
}

// VerifyCheckpointEd25519 verifies a checkpoint's Ed25519 signature.
func VerifyCheckpointEd25519(pub ed25519.PublicKey, ckpt types.Checkpoint) bool {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ckpt.Sig))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	msg := CheckpointSignMessage(ckpt.Size, ckpt.Root, ckpt.TUnix)
	return ed25519.Verify(pub, msg, sig)
}

// SignGatewayEventEd25519 signs SHA-256(body) with the gateway Ed25519 key (used for recorded gap events).
func SignGatewayEventEd25519(priv ed25519.PrivateKey, body string) string {
	digest := sha256.Sum256([]byte(body))
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, digest[:]))
}

// VerifyGatewayEventEd25519 verifies a gateway-signed event (e.g. gap event).
func VerifyGatewayEventEd25519(pub ed25519.PublicKey, body, sigB64 string) bool {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	digest := sha256.Sum256([]byte(body))
	return ed25519.Verify(pub, digest[:], sig)
}

// VerifyDeviceSignature checks an event signature using a DeviceRecord (gateway ingestion).
func VerifyDeviceSignature(dev types.DeviceRecord, body, sigB64 string) bool {
	switch dev.Alg {
	case types.AlgECDSAP256:
		pub, err := ParseECDSAPublicKey(dev.PubKey)
		if err != nil {
			return false
		}
		return VerifyEventECDSA(pub, body, sigB64)
	case types.AlgHMAC256:
		if dev.Secret == "" {
			return false
		}
		return VerifyEventHMAC(dev.Secret, body, sigB64)
	case types.AlgEd25519:
		pub, err := ParseEd25519PublicKey(dev.PubKey)
		if err != nil {
			return false
		}
		return VerifyGatewayEventEd25519(pub, body, sigB64)
	default:
		return false
	}
}
