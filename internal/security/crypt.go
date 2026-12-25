package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
)

var (
	ErrEmptyPlainText  = errors.New("plaintext cannot be empty")
	ErrEmptyCipherText = errors.New("ciphertext cannot be empty")
	ErrDecryption      = errors.New("decryption failed")
)

// getEncryptionKey derives a 32-byte key from the ENCRYPTION_KEY environment variable.
// If the variable is empty, it returns an error.
func getEncryptionKey() ([]byte, error) {
	keyStr := os.Getenv("ENCRYPTION_KEY")
	if keyStr == "" {
		return nil, errors.New("ENCRYPTION_KEY is empty; keyStr must not be empty")
	}
	hash := sha256.Sum256([]byte(keyStr))
	return hash[:], nil
}

// Encrypt encrypts plain text using AES-256-GCM.
func Encrypt(plainText string) (string, error) {
	if plainText == "" {
		return "", ErrEmptyPlainText
	}

	key, err := getEncryptionKey()
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	cipherText := gcm.Seal(nonce, nonce, []byte(plainText), nil)
	return base64.StdEncoding.EncodeToString(cipherText), nil
}

// Decrypt decrypts AES-256-GCM cipher text.
func Decrypt(cipherTextStr string) (string, error) {
	if cipherTextStr == "" {
		return "", ErrEmptyCipherText
	}

	cipherText, err := base64.StdEncoding.DecodeString(cipherTextStr)
	if err != nil {
		return "", ErrDecryption
	}

	key, err := getEncryptionKey()
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonceSize := gcm.NonceSize()
	if len(cipherText) < nonceSize {
		return "", ErrDecryption
	}

	nonce, actualCipherText := cipherText[:nonceSize], cipherText[nonceSize:]
	plainTextBytes, err := gcm.Open(nil, nonce, actualCipherText, nil)
	if err != nil {
		return "", ErrDecryption
	}

	return string(plainTextBytes), nil
}

// sealedPrefix marks a value encrypted by SealSecret. Base32 TOTP secrets never
// contain ':', so legacy plaintext rows cannot be mistaken for sealed ones.
const sealedPrefix = "enc:v1:"

// IsSealed reports whether stored was written by SealSecret.
func IsSealed(stored string) bool { return strings.HasPrefix(stored, sealedPrefix) }

// SealSecret encrypts a secret for storage at rest. Without ENCRYPTION_KEY
// (development and tests only; production refuses to start without it) the
// value is stored as-is.
func SealSecret(plain string) string {
	if plain == "" || os.Getenv("ENCRYPTION_KEY") == "" {
		return plain
	}
	enc, err := Encrypt(plain)
	if err != nil {
		slog.Error("Failed to encrypt secret; storing nothing", "error", err)
		return ""
	}
	return sealedPrefix + enc
}

// OpenSecret reverses SealSecret and passes legacy plaintext through. A sealed
// value that cannot be decrypted yields "", so callers fail closed.
func OpenSecret(stored string) string {
	if !IsSealed(stored) {
		return stored
	}
	plain, err := Decrypt(strings.TrimPrefix(stored, sealedPrefix))
	if err != nil {
		slog.Error("Failed to decrypt stored secret (was ENCRYPTION_KEY changed?)", "error", err)
		return ""
	}
	return plain
}

// HashToken is the stored form of a token that is looked up by value (emailed links,
// feed URLs, invite codes). They are random, so they need neither a salt nor a slow hash.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// WebhookKey derives the key that signs one user's webhooks from WEBHOOK_SECRET, so
// nobody can forge messages to another user. It returns "" without a secret.
func WebhookKey(secret string, userID int) string {
	if secret == "" {
		return ""
	}
	key, err := hkdf.Key(sha256.New, []byte(secret), nil, "vulfixx webhook user "+strconv.Itoa(userID), sha256.Size)
	if err != nil {
		slog.Error("Failed to derive webhook key", "error", err)
		return ""
	}
	return hex.EncodeToString(key)
}
