package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
)

var (
	ErrInvalidCreds = errors.New("invalid login or password")
)

type Storage struct {
	file string
	mu   sync.RWMutex
	data *JSONFile
}

func New(filePath string) (*Storage, error) {
	s := &Storage{file: filePath}
	if err := s.load(); err != nil {
		return nil, fmt.Errorf("failed to load storage: %w", err)
	}
	return s, nil
}

func (s *Storage) load() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	data, err := os.ReadFile(s.file)
	if err != nil {
		if os.IsNotExist(err) {
			s.data = &JSONFile{Users: []JSONUser{}}
			return s.save()
		}
		return err
	}

	var jf JSONFile
	if err := json.Unmarshal(data, &jf); err != nil {
		return err
	}
	s.data = &jf
	return nil
}

func (s *Storage) save() error {
	data, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.file, data, 0644)
}

func (s *Storage) GetUserByLogin(login string) (*JSONUser, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for i := range s.data.Users {
		if s.data.Users[i].Login == login {
			return &s.data.Users[i], nil
		}
	}
	return nil, ErrInvalidCreds
}
