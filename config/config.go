package config

import (
	"os"
	"strconv"
)

type Config struct {
	Host     string
	Port     int
	Prefix   string
	JsonFile string
	Debug    bool
}

func Load() *Config {
	return &Config{
		Host:     getEnv("HOST", "0.0.0.0"),
		Port:     getEnvAsInt("PORT", 8080),
		Prefix:   getEnv("PREFIX", ""),
		JsonFile: getEnv("JSON_FILE", "data.json"),
		Debug:    getEnv("DEBUG", "false") == "true",
	}
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func getEnvAsInt(key string, defaultValue int) int {
	if value := os.Getenv(key); value != "" {
		if result, err := strconv.Atoi(value); err == nil {
			return result
		}
	}
	return defaultValue
}
