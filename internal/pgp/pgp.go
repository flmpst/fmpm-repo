package pgp

import (
	"bytes"
	"crypto"
	"fmt"
	"os"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// GenerateKeyPair generates an armored OpenPGP keypair in pure Go (no external gpg binary).
func GenerateKeyPair(name, comment, email string) (pubArmor, secArmor, fingerprint string, err error) {
	cfg := &packet.Config{
		DefaultHash: crypto.SHA256,
	}
	entity, err := openpgp.NewEntity(name, comment, email, cfg)
	if err != nil {
		return "", "", "", fmt.Errorf("generate openpgp entity: %w", err)
	}

	var pubBuf bytes.Buffer
	pubW, err := armor.Encode(&pubBuf, openpgp.PublicKeyType, nil)
	if err != nil {
		return "", "", "", err
	}
	if err := entity.Serialize(pubW); err != nil {
		return "", "", "", err
	}
	if err := pubW.Close(); err != nil {
		return "", "", "", err
	}

	var secBuf bytes.Buffer
	secW, err := armor.Encode(&secBuf, openpgp.PrivateKeyType, nil)
	if err != nil {
		return "", "", "", err
	}
	if err := entity.SerializePrivate(secW, cfg); err != nil {
		return "", "", "", err
	}
	if err := secW.Close(); err != nil {
		return "", "", "", err
	}

	fp := fmt.Sprintf("%X", entity.PrimaryKey.Fingerprint)
	return pubBuf.String(), secBuf.String(), fp, nil
}

// SignDetached creates an ASCII-armored detached OpenPGP signature (.sig) for payload using an armored private key file.
func SignDetached(payload []byte, privKeyPath, passphrase string) ([]byte, error) {
	keyFile, err := os.Open(privKeyPath)
	if err != nil {
		return nil, fmt.Errorf("open private key: %w", err)
	}
	defer keyFile.Close()

	keyring, err := openpgp.ReadArmoredKeyRing(keyFile)
	if err != nil {
		return nil, fmt.Errorf("read armored private key: %w", err)
	}
	if len(keyring) == 0 {
		return nil, fmt.Errorf("no OpenPGP keys found in %s", privKeyPath)
	}
	signer := keyring[0]
	if signer.PrivateKey == nil {
		return nil, fmt.Errorf("key in %s does not contain a private key", privKeyPath)
	}
	if signer.PrivateKey.Encrypted {
		if err := signer.PrivateKey.Decrypt([]byte(passphrase)); err != nil {
			return nil, fmt.Errorf("decrypt private key: %w", err)
		}
	}

	var sigBuf bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&sigBuf, signer, bytes.NewReader(payload), nil); err != nil {
		return nil, fmt.Errorf("detach sign: %w", err)
	}
	return sigBuf.Bytes(), nil
}

// VerifyDetached verifies an ASCII-armored detached OpenPGP signature against payload using an armored public key file.
func VerifyDetached(payload, sigBytes []byte, pubKeyPath string) (string, error) {
	keyFile, err := os.Open(pubKeyPath)
	if err != nil {
		return "", fmt.Errorf("open public key: %w", err)
	}
	defer keyFile.Close()

	keyring, err := openpgp.ReadArmoredKeyRing(keyFile)
	if err != nil {
		return "", fmt.Errorf("read armored public key: %w", err)
	}

	signer, err := openpgp.CheckArmoredDetachedSignature(keyring, bytes.NewReader(payload), bytes.NewReader(sigBytes), nil)
	if err != nil {
		return "", fmt.Errorf("signature verification failed: %w", err)
	}
	return fmt.Sprintf("%X", signer.PrimaryKey.Fingerprint), nil
}
