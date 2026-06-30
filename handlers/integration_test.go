package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/cors"
	"github.com/gofiber/fiber/v2/middleware/recover"

	"matrix-widget-security/config"
	"matrix-widget-security/storage"
)

func TestLoginIntegration(t *testing.T) {
	password := "testpass"
	plaintext := "my-secret-access-data"

	// generate SHA-512 crypt hash
	hashBytes, err := exec.Command("openssl", "passwd", "-6", "-salt", "testsalt123456", password).Output()
	if err != nil {
		t.Skipf("openssl not available: %v", err)
	}
	passwordHash := strings.TrimSpace(string(hashBytes))

	// generate OpenSSL-encrypted access (old EVP_BytesToKey with MD5)
	cmd := exec.Command("openssl", "enc", "-aes-256-cbc", "-base64", "-pass", "pass:"+password, "-md", "md5")
	cmd.Stdin = strings.NewReader(plaintext)
	encOut, err := cmd.Output()
	if err != nil {
		t.Skipf("openssl enc failed: %v", err)
	}
	accessEncrypted := strings.TrimSpace(string(encOut))

	// temp JSON file
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "data.json")

	users := storage.JSONFile{
		Users: []storage.JSONUser{
			{Login: "ivan", Password: passwordHash, Access: accessEncrypted},
		},
	}
	data, _ := json.MarshalIndent(users, "", "  ")
	if err := os.WriteFile(jsonPath, data, 0644); err != nil {
		t.Fatal(err)
	}

	// start app
	store, err := storage.New(jsonPath)
	if err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{Prefix: "/api", Host: "127.0.0.1", Port: 0}
	app := fiber.New(fiber.Config{DisableStartupMessage: true})
	app.Use(recover.New())
	app.Use(cors.New())

	h := New(store, cfg)
	app.Get("/api/:credentials", h.Login)

	tests := []struct {
		name       string
		url        string
		wantStatus int
		wantBody   string
	}{
		{
			name:       "valid login",
			url:        "/api/ivan:testpass",
			wantStatus: http.StatusOK,
			wantBody:   plaintext,
		},
		{
			name:       "wrong password",
			url:        "/api/ivan:wrongpass",
			wantStatus: http.StatusUnauthorized,
			wantBody:   "",
		},
		{
			name:       "non-existent user",
			url:        "/api/nobody:pass",
			wantStatus: http.StatusUnauthorized,
			wantBody:   "",
		},
		{
			name:       "missing colon",
			url:        "/api/nocolon",
			wantStatus: http.StatusBadRequest,
			wantBody:   "",
		},

	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.url, nil)
			resp, err := app.Test(req, 5000)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != tt.wantStatus {
				t.Fatalf("expected status %d, got %d", tt.wantStatus, resp.StatusCode)
			}
			if tt.wantBody != "" {
				body := make([]byte, len(tt.wantBody)*2)
				n, _ := resp.Body.Read(body)
				got := strings.TrimSpace(string(body[:n]))
				if got != tt.wantBody {
					t.Fatalf("expected body %q, got %q", tt.wantBody, got)
				}
			}
		})
	}
}
