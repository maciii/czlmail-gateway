// A synthetic oracle. The host environment is cleared before loading config.
// Use Go's config/config_test.go inert zero buffer and never emit its contents.
package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/woodchen-ink/czlmail-gateway/config"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	os.Clearenv()
	var cases []struct {
		Env        map[string]string
		KeyPresent bool
	}
	check(json.NewDecoder(os.Stdin).Decode(&cases))
	out := json.NewEncoder(os.Stdout)
	for _, c := range cases {
		os.Clearenv()
		for k, v := range c.Env {
			switch k {
			case config.EnvListen, config.EnvBaseURL, config.EnvWebDir, config.EnvDataDir, config.EnvTrustedProxies:
				check(os.Setenv(k, v))
			default:
				panic("unexpected setting")
			}
		}
		if c.KeyPresent {
			check(os.Setenv(config.EnvMasterKey, base64.StdEncoding.EncodeToString(make([]byte, config.MasterKeySize))))
		}
		cfg, err := config.Load()
		if err != nil {
			check(out.Encode(map[string]any{"error": err.Error()}))
			continue
		}
		index := filepath.Join(cfg.DataDir, "upstreams", "test_A-1.sqlite")
		check(out.Encode(map[string]any{
			"public": cfg.PublicEnv(), "secure": cfg.SecureCookies(), "proxyConfigured": cfg.Proxies != nil,
			"main": filepath.Join(cfg.DataDir, "gateway.sqlite"), "index": index,
			"cache": filepath.Join(cfg.DataDir, "cache", "mail"), "admin": cfg.BaseURL + "/admin/",
		}))
	}
}
