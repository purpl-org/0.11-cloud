package vars

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
)

var DisableWhiteList bool = false

const (
	UserInfoFile    = "secrets/user-info.json"
	IPWhitelistFile = "secrets/ip-whitelist.json"
	SecretsWebroot  = "webroot/"
	// poll cert/key combo every hour
	PollHrs = 1
	
	// Hardcoded configuration values
	CertFileEnv      = "/etc/letsencrypt/live/api.froggitti.net/fullchain.pem"
	KeyFileEnv       = "/etc/letsencrypt/live/api.froggitti.net/privkey.pem"
	WeatherAPIKeyEnv = "jf4987ghw5o7yn97hgd854hngd78h4"
	VoskModelPathEnv = "/servers/drive2/0.11-cloud/vosk-model-small-en-us-0.15"
	ChipperPortEnv   = "444"
	WebPortEnv       = "5051"
)

var TLSCert []byte
var TLSKey []byte

var UserInfo []Vector_UserInfo
var IPWhitelists []IPWhitelist

var UserDataMutex sync.Mutex
var IPWhitelistMutex sync.Mutex

type IPWhitelist struct {
	ESN string `json:"esn"`
	IP  string `json:"ip"`
}

type Vector_UserInfo struct {
	ESN      string        `json:"esn"`
	Location string        `json:"location"`
	KG       Vector_KGInfo `json:"kg"`
}

type Vector_KGInfo struct {
	Enabled   bool   `json:"enabled"`
	Prompt    string `json:"prompt"`
	Service   string `json:"service"`
	APIKey    string `json:"apikey"`
	ClientKey string `json:"clientkey"`
}

func Init() {
	var err error
	// deal with secrets
	fmt.Println("loading secrets")
	os.Mkdir("./secrets", 0777)
	uInfo, err := os.ReadFile(UserInfoFile)
	if err != nil {
		fmt.Println("creating secrets")
		os.Create(UserInfoFile)
	}
	err = json.Unmarshal(uInfo, &UserInfo)
	if err != nil {
		fmt.Println("error unmarshaling user info: " + err.Error())
	}

	ipW, err := os.ReadFile(IPWhitelistFile)
	if err != nil {
		fmt.Println("creating IP whitelist file")
		os.Create(IPWhitelistFile)
	}
	err = json.Unmarshal(ipW, &IPWhitelists)
	if err != nil {
		fmt.Println("error unmarshaling IP whitelist: " + err.Error())
	}

	// open the cert and key using hardcoded paths
	TLSCert, err = os.ReadFile(CertFileEnv)
	if err != nil {
		fmt.Println("can't read TLS cert file: " + err.Error())
		os.Exit(1)
	}
	
	TLSKey, err = os.ReadFile(KeyFileEnv)
	if err != nil {
		fmt.Println("can't read TLS key file: " + err.Error())
		os.Exit(1)
	}
}

func GetUserInfo(esn string) (bool, Vector_UserInfo) {
	UserDataMutex.Lock()
	defer UserDataMutex.Unlock()
	for _, info := range UserInfo {
		if info.ESN == esn {
			return false, info
		}
	}
	return true, Vector_UserInfo{}
}

func ChangeUserInfo(uInfo Vector_UserInfo) {
	UserDataMutex.Lock()
	defer UserDataMutex.Unlock()
	for i, info := range UserInfo {
		if info.ESN == uInfo.ESN {
			fmt.Println("changing " + uInfo.ESN + "'s userinfo")
			UserInfo[i] = uInfo
			SaveUserInfo()
			return
		}
	}
	fmt.Println("adding " + uInfo.ESN + " to userinfo")
	UserInfo = append(UserInfo, uInfo)
	SaveUserInfo()
}

func SaveUserInfo() error {
	jsonBytes, err := json.Marshal(UserInfo)
	if err != nil {
		fmt.Println("error saving user info " + err.Error())
		return err
	}
	os.WriteFile(UserInfoFile, jsonBytes, 0777)
	return nil
}

func SaveIPWhitelist() error {
	if DisableWhiteList {
		return nil
	}
	jsonBytes, err := json.Marshal(IPWhitelists)
	if err != nil {
		fmt.Println("error saving user info " + err.Error())
		return err
	}
	os.WriteFile(IPWhitelistFile, jsonBytes, 0777)
	return nil
}

func AddToIPWhitelist(ipAddr, esn string) {
	if DisableWhiteList {
		return
	}
	UserDataMutex.Lock()
	defer UserDataMutex.Unlock()
	for i, wl := range IPWhitelists {
		if wl.ESN == esn {
			if wl.IP != ipAddr {
				IPWhitelists[i].IP = ipAddr
				SaveIPWhitelist()
			}
			return
		}
	}
	var newWl IPWhitelist
	newWl.ESN = esn
	newWl.IP = ipAddr
	IPWhitelists = append(IPWhitelists, newWl)
	fmt.Println("adding " + ipAddr + " to IP whitelist")
	SaveIPWhitelist()
}

func IsInWhitelist(ipAddr, esn string) (is, ESNmatches bool) {
	if DisableWhiteList {
		return true, true
	}
	UserDataMutex.Lock()
	defer UserDataMutex.Unlock()
	for _, wl := range IPWhitelists {
		if wl.IP == ipAddr {
			if wl.ESN == esn {
				return true, true
			}
			return true, false
		}
	}
	return false, false
}
