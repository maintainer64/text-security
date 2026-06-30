package storage

type JSONUser struct {
	Login    string `json:"login"`
	Password string `json:"password"`
	Access   string `json:"access"`
}

type JSONFile struct {
	Users []JSONUser `json:"users"`
}
