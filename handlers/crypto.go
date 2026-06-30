package handlers

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

var itoa64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func b64From24bit(b2, b1, b0 byte, n int) string {
	var dst strings.Builder
	w := uint32(b2)<<16 | uint32(b1)<<8 | uint32(b0)
	for n > 0 {
		dst.WriteByte(itoa64[w&0x3f])
		w >>= 6
		n--
	}
	return dst.String()
}

func cryptBase64Encode(digest []byte) string {
	if len(digest) != 64 {
		return ""
	}

	perm := [][3]byte{
		{0, 21, 42},
		{22, 43, 1},
		{44, 2, 23},
		{3, 24, 45},
		{25, 46, 4},
		{47, 5, 26},
		{6, 27, 48},
		{28, 49, 7},
		{50, 8, 29},
		{9, 30, 51},
		{31, 52, 10},
		{53, 11, 32},
		{12, 33, 54},
		{34, 55, 13},
		{56, 14, 35},
		{15, 36, 57},
		{37, 58, 16},
		{59, 17, 38},
		{18, 39, 60},
		{40, 61, 19},
		{62, 20, 41},
	}

	var result strings.Builder
	for _, p := range perm {
		result.WriteString(b64From24bit(digest[p[0]], digest[p[1]], digest[p[2]], 4))
	}
	result.WriteString(b64From24bit(0, 0, digest[63], 2))
	return result.String()
}

func verifyCryptSHA512(password, hash string) (bool, error) {
	if !strings.HasPrefix(hash, "$6$") {
		return false, fmt.Errorf("unsupported hash format: %s", hash)
	}

	parts := strings.Split(hash, "$")
	if len(parts) < 4 {
		return false, errors.New("invalid hash format")
	}

	var salt string
	var expectedHash string
	rounds := 5000

	if strings.HasPrefix(parts[2], "rounds=") {
		r, err := strconv.Atoi(parts[2][7:])
		if err != nil {
			return false, fmt.Errorf("invalid rounds: %w", err)
		}
		rounds = r
		salt = parts[3]
		expectedHash = parts[4]
	} else {
		salt = parts[2]
		expectedHash = parts[3]
	}

	if rounds < 1000 {
		rounds = 1000
	}
	if rounds > 999999999 {
		rounds = 999999999
	}

	pw := []byte(password)
	s := []byte(salt)
	plen := len(pw)
	slen := len(s)

	// Step 1: compute digest B = H(password || salt || password)
	h := sha512.New()
	h.Write(pw)
	h.Write(s)
	h.Write(pw)
	bDigest := h.Sum(nil)

	// Step 2: compute digest A (final)
	// Start: H(password || salt)
	h2 := sha512.New()
	h2.Write(pw)
	h2.Write(s)

	// Append first min(plen, 64) bytes of B (OpenSSL compatibility)
	n := plen
	for ; n > 64; n -= 64 {
		h2.Write(bDigest)
	}
	h2.Write(bDigest[:n])

	// Then add bits based on password length
	n = plen
	for ; n > 0; n >>= 1 {
		if n&1 != 0 {
			h2.Write(bDigest)
		} else {
			h2.Write(pw)
		}
	}
	aDigest := h2.Sum(nil)

	// Step 3: compute DP bytes (pBytes)
	h3 := sha512.New()
	for cnt := 0; cnt < plen; cnt++ {
		h3.Write(pw)
	}
	dpTemp := h3.Sum(nil)

	pBytes := make([]byte, 0, plen)
	for len(pBytes) < plen {
		pBytes = append(pBytes, dpTemp...)
	}
	pBytes = pBytes[:plen]

	// Step 4: compute DS bytes (sBytes)
	h4 := sha512.New()
	for cnt := 0; cnt < 16+int(aDigest[0]); cnt++ {
		h4.Write(s)
	}
	dsTemp := h4.Sum(nil)

	sBytes := make([]byte, 0, slen)
	for len(sBytes) < slen {
		sBytes = append(sBytes, dsTemp...)
	}
	sBytes = sBytes[:slen]

	// Step 5: rounds loop
	digest := aDigest

	for r := 0; r < rounds; r++ {
		h5 := sha512.New()
		if r&1 != 0 {
			h5.Write(pBytes)
		} else {
			h5.Write(digest)
		}
		if r%3 != 0 {
			h5.Write(sBytes)
		}
		if r%7 != 0 {
			h5.Write(pBytes)
		}
		if r&1 != 0 {
			h5.Write(digest)
		} else {
			h5.Write(pBytes)
		}
		digest = h5.Sum(nil)
	}

	encoded := cryptBase64Encode(digest)

	if expectedHash != encoded {
		return false, nil
	}

	if strings.HasPrefix(parts[2], "rounds=") {
		expected := fmt.Sprintf("$6$rounds=%d$%s$%s", rounds, salt, encoded)
		return expected == hash, nil
	}
	expected := fmt.Sprintf("$6$%s$%s", salt, encoded)
	return expected == hash, nil
}

func opensslEVPBytesToKey(password, salt []byte, keyLen, ivLen int) ([]byte, []byte) {
	var derived []byte
	var hash [md5.Size]byte
	data := make([]byte, 0, len(password)+len(salt))

	for len(derived) < keyLen+ivLen {
		data = data[:0]
		if len(derived) > 0 {
			data = append(data, derived[len(derived)-md5.Size:]...)
		}
		data = append(data, password...)
		data = append(data, salt...)
		hash = md5.Sum(data)
		derived = append(derived, hash[:]...)
	}

	return derived[:keyLen], derived[keyLen : keyLen+ivLen]
}

func opensslDecrypt(ciphertext, password string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", fmt.Errorf("base64 decode failed: %w", err)
	}

	if len(data) < 16 || string(data[:8]) != "Salted__" {
		return "", errors.New("invalid OpenSSL format: missing Salted__ prefix")
	}

	salt := data[8:16]
	encData := data[16:]

	key, iv := opensslEVPBytesToKey([]byte(password), salt, 32, 16)

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("aes new cipher failed: %w", err)
	}

	if len(encData) < aes.BlockSize {
		return "", errors.New("ciphertext too short")
	}

	mode := cipher.NewCBCDecrypter(block, iv)
	plaintext := make([]byte, len(encData))
	mode.CryptBlocks(plaintext, encData)

	padLen := int(plaintext[len(plaintext)-1])
	if padLen > aes.BlockSize || padLen > len(plaintext) {
		return "", errors.New("invalid padding")
	}
	for i := len(plaintext) - padLen; i < len(plaintext); i++ {
		if plaintext[i] != byte(padLen) {
			return "", errors.New("invalid PKCS7 padding")
		}
	}

	return string(plaintext[:len(plaintext)-padLen]), nil
}
