package handlers

import (
	"matrix-widget-security/config"
	"matrix-widget-security/storage"
	"strings"

	"github.com/gofiber/fiber/v2"
)

type Handler struct {
	store  *storage.Storage
	config *config.Config
}

func New(store *storage.Storage, cfg *config.Config) *Handler {
	return &Handler{store: store, config: cfg}
}

func (h *Handler) HealthCheck(c *fiber.Ctx) error {
	return c.JSON(fiber.Map{"status": "ok"})
}

func (h *Handler) Login(c *fiber.Ctx) error {
	credentials := c.Params("credentials")
	if credentials == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "credentials required"})
	}

	parts := strings.SplitN(credentials, ":", 2)
	if len(parts) != 2 {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid format, expected login:password"})
	}

	login := parts[0]
	password := parts[1]

	user, err := h.store.GetUserByLogin(login)
	if err != nil {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "invalid login or password"})
	}

	ok, err := verifyCryptSHA512(password, user.Password)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "password verification failed"})
	}
	if !ok {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "invalid login or password"})
	}

	access, err := opensslDecrypt(user.Access, password)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to decrypt access"})
	}

	return c.SendString(access)
}
