package handlers

import (
	"os/exec"
	"strings"
	"testing"
)

func opensslHash(password, salt string) (string, error) {
	out, err := exec.Command("openssl", "passwd", "-6", "-salt", salt, password).Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func TestVerifyCryptSHA512(t *testing.T) {
	hash := "$6$testsalt$zcc0po6c786cz9LdMIli0E4Zox6uXK6Khb536rxCF/JO..UDVYHeg9zCKnpkm0FyMFumVno4DCKiS8pQLicRP."
	ok, err := verifyCryptSHA512("testpass", hash)
	if err != nil {
		t.Fatalf("Error: %v", err)
	}
	if !ok {
		t.Fatal("Password should match")
	}
}

func TestVerifyCryptSHA512WrongPassword(t *testing.T) {
	hash := "$6$testsalt$zcc0po6c786cz9LdMIli0E4Zox6uXK6Khb536rxCF/JO..UDVYHeg9zCKnpkm0FyMFumVno4DCKiS8pQLicRP."
	ok, err := verifyCryptSHA512("wrongpass", hash)
	if err != nil {
		t.Fatalf("Error: %v", err)
	}
	if ok {
		t.Fatal("Wrong password should not match")
	}
}

func TestVerifyCryptSHA512AgainstOpenSSL(t *testing.T) {
	passwords := []string{"a", "ab", "testpass", "password123", "hello world"}
	salts := []string{"b", "xy", "testsalt", "abcdefghijklmnop"}

	for _, pw := range passwords {
		for _, salt := range salts {
			hash, err := opensslHash(pw, salt)
			if err != nil {
				t.Skipf("openssl not available: %v", err)
			}
			ok, err := verifyCryptSHA512(pw, hash)
			if err != nil {
				t.Fatalf("Error verifying %q/%q: %v", pw, salt, err)
			}
			if !ok {
				t.Fatalf("Password %q should match hash %q (salt %q)", pw, hash, salt)
			}
		}
	}
}
